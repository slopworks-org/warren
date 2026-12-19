package org.slopworks.warren.vpn

import android.app.PendingIntent
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.OsConstants
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.slopworks.warren.agent.AgentClient
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import java.io.IOException

internal typealias Phase = org.slopworks.warren.ui.WarrenVpnStatus
internal data class VpnStatus(
    val phase: Phase,
    val peers: List<PeerPath>? = null,
    val externalRoutes: List<ExternalRoutePath> = emptyList(),
    val failed: Boolean = false,
    val routesLoading: Boolean = false,
)

internal enum class PeerPoll(val waitSeconds: Int, private val leaseSeconds: Int) {
    LAN(5, 12),
    NO_LAN(50, 120);

    // Both 200 and 304 renew the lease. Bound it to the request so a reply
    // delivered after suspend cannot revive a stale authorization.
    fun renewedDeadline(startNanos: Long, receivedNanos: Long): Long? =
        (startNanos + leaseSeconds * 1_000_000_000L).takeIf { receivedNanos < it }

    // Half a lease covers a normal poll and its network overhead. After a
    // longer scheduling delay, ask for confirmation immediately.
    fun waitWithinLease(now: Long, deadline: Long): Int =
        if (deadline - now >= leaseSeconds * 1_000_000_000L / 2) waitSeconds else 0
}

internal const val DEFAULT_TUNNEL_MTU = 1376
internal const val MIN_TUNNEL_MTU = 1280
// IPv6 (40) + UDP (8) + relay envelope (32) + WireGuard data header/tag (32) + padding (12).
private const val TUNNEL_OVERHEAD = 124

internal fun tunnelMtu(underlay: UnderlaySnapshot<*>): Int {
    val linkMtu = underlay.links.mtu
    if (linkMtu <= 0) {
        return if (underlay.transport == Transport.OTHER) MIN_TUNNEL_MTU else DEFAULT_TUNNEL_MTU
    }
    return (linkMtu - TUNNEL_OVERHEAD).coerceIn(MIN_TUNNEL_MTU, DEFAULT_TUNNEL_MTU)
}

internal class TunnelSession(
    private val service: WarrenVpnService,
    private val store: ProfileStore,
    private val pending: PendingIntent,
    private val acceptExternalRoutes: StateFlow<Boolean>,
    private val publish: (VpnStatus) -> Unit,
) {
    suspend fun run(underlay: Underlay, endpoints: HubEndpoints) = lifetime.run {
        runSession(underlay, endpoints)
    }

    private suspend fun runSession(underlay: Underlay, endpoints: HubEndpoints) = withContext(Dispatchers.IO) {
        var pendingExternalRoutes: Set<Prefix> = emptySet()
        while (currentCoroutineContext().isActive) {
            val profile = store.activeProfile() ?: return@withContext
            val installedExternalRoutes = if (acceptExternalRoutes.value) pendingExternalRoutes else emptySet()
            pendingExternalRoutes = runSingleInterface(underlay, endpoints, profile, installedExternalRoutes)
                ?: return@withContext
        }
    }

    private suspend fun runSingleInterface(
        underlay: Underlay,
        endpoints: HubEndpoints,
        initialProfile: Profile,
        installedExternalRoutes: Set<Prefix>,
    ): Set<Prefix>? {
        var profile = initialProfile
        val ip = profile.config.address.ip
        var installed = profile.config
        val mtu = tunnelMtu(underlay)
        val relaySession = java.util.UUID.randomUUID().toString().replace("-", "")
        val builder = service.Builder()
            .setSession("Warren")
            .setMtu(mtu)
            .addAddress(ip.inet(), profile.config.address.bits)
            .allowFamily(OsConstants.AF_INET6)
            .setConfigureIntent(pending)
            .setUnderlyingNetworks(arrayOf(underlay.network))
            .setMetered(false)
        profile.config.hub.allowed.forEach { route ->
            builder.addRoute(route.network().inet(), route.bits)
        }
        installedExternalRoutes.forEach { route ->
            builder.addRoute(route.network().inet(), route.bits)
        }
        val fd = checkNotNull(builder.establish()) { "VPN permission is unavailable" }.detachFd()
        check(WireGuard.open(fd, ip.bits, Ipv4.parse(installed.control.host).bits, installed.control.port))
        var rebuildRoutes: Set<Prefix>? = null
        try {
            bindSockets(underlay)
            var hubConfig = hubUapi(profile, endpoints).also { installHub(it, endpoints) }
            val port = WireGuard.lanPort().also { check(it in 1..65535) }
            val emptyLan = "private_key=${profile.privateKey}\nreplace_peers=true\n"
            // The saved config gives us enough information to reach the control
            // listener. Only a live poll can authorize receiving or sending LAN traffic.
            check(WireGuard.setLan(emptyLan, "", 0, ""))
            // Serialize publication with LAN replacement so the ticker cannot
            // publish obsolete proof after an ACL edit or during recovery.
            withContext(Dispatchers.IO.limitedParallelism(1)) {
                withLiveRoutes(
                    underlay.wifi,
                    { WireGuard.directPaths().lineSequence().toSet() },
                    publish,
                    disableForwarding = { WireGuard.setForwarding(false) },
                ) {
                    var latestConfig: AgentConfig? = null
                    var latestPeers: List<Peer> = emptyList()
                    var latestResolved: List<ResolvedExternalRoute> = emptyList()
                    coroutineScope {
                        val pollJob = launch {
                            var first = true
                            var lanDeadline = 0L
                            var failures = 0
                            val poll = if (underlay.lan.isEmpty()) PeerPoll.NO_LAN else PeerPoll.LAN
                            while (currentCoroutineContext().isActive) {
                                val before = SystemClock.elapsedRealtime()
                                val requestNanos = SystemClock.elapsedRealtimeNanos()
                                val wait = if (first || failures > 0) 0 else poll.waitWithinLease(requestNanos, lanDeadline)
                                val updated = try {
                                    AgentClient.poll(profile.config, wait, underlay.lan, port, relaySession, onForbidden = ::revoke)
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: IOException) {
                                    if (e is AgentException && e.failure == AgentFailure.REVOKED) throw e
                                    clear()
                                    check(WireGuard.setLan(emptyLan, "", 0, ""))
                                    publish(VpnStatus(Phase.RECOVERING, failed = true))
                                    // Give a working endpoint time to recover from a transient control failure.
                                    // A candidate that has never reached control can yield immediately.
                                    if (first || ++failures >= 3) {
                                        endpoints.failed()
                                        throw e
                                    }
                                    delay(1000L * failures)
                                    continue
                                }
                                if (updated == null && profile.config.isBootstrap) {
                                    // An unchanged reply cannot authorize bootstrap-only state.
                                    delay(1000)
                                    continue
                                }
                                failures = 0
                                first = false
                                lanDeadline = poll.renewedDeadline(requestNanos, SystemClock.elapsedRealtimeNanos()) ?: 0L
                                if (lanDeadline == 0L) continue
                                if (updated != null) {
                                    profile = profile.withConfig(updated)
                                }
                                val resolvedExternalRoutes = profile.config.resolveExternalRoutes(
                                    acceptExternalRoutes.value,
                                    underlay.lan,
                                )
                                val activeSubnets = resolvedExternalRoutes.activeSubnets()
                                val baseChanged = updated != null && (
                                    updated.address != installed.address ||
                                        updated.hub.allowed != installed.hub.allowed ||
                                        updated.control != installed.control
                                    )
                                if (baseChanged || needsOsRouteRebuild(installedExternalRoutes, activeSubnets)) {
                                    check(WireGuard.setLan(emptyLan, "", 0, ""))
                                    if (updated != null) store.saveConfig(profile)
                                    rebuildRoutes = activeSubnets
                                    return@launch
                                }
                                val peers = profile.config.eligibleLan(underlay.lan)
                                val relay = profile.config.relay
                                val relayConfig = relay?.let { r ->
                                    val server = endpoints.select(profile.config.hub.endpoint).copy(port = r.port)
                                    buildString {
                                        appendLine("$server ${r.secret}")
                                        r.peers.forEach { p ->
                                            val direct = p.direct?.takeIf { at ->
                                                val host = Ipv4.parse(at.host)
                                                underlay.lan.any { it.contains(host) && it.ip != host }
                                            }
                                            appendLine("${p.address} ${direct ?: "-"} ${p.key}")
                                        }
                                    }
                                }.orEmpty()
                                val directConfig = directUapi(emptyLan, peers, relay, activeSubnets)
                                val addresses = (peers.map { it.allowed.single().ip } + relay?.peers.orEmpty().map { it.address }).joinToString("\n")
                                check(WireGuard.setLan(directConfig, addresses, lanDeadline, relayConfig))
                                val routesChanged = resolvedExternalRoutes != latestResolved
                                latestConfig = profile.config
                                latestPeers = peers
                                latestResolved = resolvedExternalRoutes
                                if (!ready || updated != null || routesChanged) {
                                    update(profile.config, peers, resolvedExternalRoutes)
                                }
                                if (updated != null) {
                                    store.saveConfig(profile)
                                    val candidate = hubUapi(profile, endpoints)
                                    if (candidate != hubConfig) {
                                        installHub(candidate, endpoints)
                                        hubConfig = candidate
                                        first = true
                                    }
                                    installed = updated
                                }
                                WireGuard.setForwarding(true)
                                val elapsed = SystemClock.elapsedRealtime() - before
                                if (elapsed < 1000) delay(1000 - elapsed)
                            }
                        }
                        val prefJob = launch {
                            acceptExternalRoutes.drop(1).collect { accept ->
                                val cfg = latestConfig ?: return@collect
                                val resolved = cfg.resolveExternalRoutes(accept, underlay.lan)
                                val nextActive = resolved.activeSubnets()
                                if (needsOsRouteRebuild(installedExternalRoutes, nextActive)) {
                                    check(WireGuard.setLan(emptyLan, "", 0, ""))
                                    rebuildRoutes = nextActive
                                    pollJob.cancel()
                                } else if (resolved != latestResolved) {
                                    latestResolved = resolved
                                    if (ready) update(cfg, latestPeers, resolved)
                                }
                            }
                        }
                        pollJob.join()
                        prefJob.cancel()
                    }
                }
            }
        } finally {
            WireGuard.close()
        }
        return rebuildRoutes
    }

    companion object {
        val lifetime = TunnelLifetime()
    }

    private fun bindSockets(underlay: Underlay) {
        for (mesh in listOf(false, true)) for (ipv6 in listOf(false, true)) {
            val fd = WireGuard.socket(mesh, ipv6)
            if (fd < 0) {
                if (!ipv6) error("WireGuard socket unavailable")
                continue
            }
            check(service.protect(fd))
            ParcelFileDescriptor.fromFd(fd).use { underlay.network.bindSocket(it.fileDescriptor) }
        }
    }

    private fun installHub(config: String, endpoints: HubEndpoints) {
        if (!WireGuard.setHub(config)) {
            endpoints.failed()
            error("WireGuard rejected hub configuration")
        }
    }

    private fun hubUapi(profile: Profile, endpoints: HubEndpoints): String {
        val peer = profile.config.hub
        val endpoint = endpoints.select(peer.endpoint).toString()
        return buildString {
            appendLine("private_key=${profile.privateKey}")
            appendLine("replace_peers=true")
            val relay = profile.config.relay
            val hubPeer = if (relay == null) peer else peer.copy(
                allowed = (listOf(Ipv4.parse(profile.config.control.host)) + relay.hubIps).map { Prefix(it, 32) },
            )
            appendPeer(hubPeer, endpoint)
        }
    }

    private fun StringBuilder.appendPeer(peer: Peer, endpoint: String) {
        appendLine("public_key=${peer.key}")
        appendLine("endpoint=$endpoint")
        appendLine("persistent_keepalive_interval=${peer.keepalive}")
        peer.allowed.forEach { appendLine("allowed_ip=$it") }
    }
}

internal fun directUapi(
    emptyLan: String,
    peers: List<Peer>,
    relay: org.slopworks.warren.agent.RelayConfig?,
    activeSubnets: Set<Prefix>,
): String = buildString {
    append(emptyLan)
    peers.forEach { peer ->
        appendLine("public_key=${peer.key}")
        appendLine("endpoint=${peer.endpoint}")
        appendLine("persistent_keepalive_interval=${peer.keepalive}")
        peer.allowed.forEach { appendLine("allowed_ip=$it") }
        appendLine("allowed_ip=${peer.allowed.single().ip.probeAddress()}/128")
    }
    relay?.peers?.forEach { p ->
        appendLine("public_key=${p.key}")
        appendLine("endpoint=e2ee/${p.address}")
        appendLine("allowed_ip=${p.address}/32")
        p.subnets.filter { it in activeSubnets }.forEach { subnet ->
            appendLine("allowed_ip=$subnet")
        }
        appendLine("persistent_keepalive_interval=${p.keepalive}")
    }
}
