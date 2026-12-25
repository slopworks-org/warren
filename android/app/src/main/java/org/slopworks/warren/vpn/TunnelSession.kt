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
import org.slopworks.warren.agent.DnsConfig
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import java.io.IOException
import java.net.InetAddress

internal typealias Phase = org.slopworks.warren.ui.WarrenVpnStatus
internal data class VpnStatus(
    val phase: Phase,
    val peers: List<PeerPath>? = null,
    val externalRoutes: List<ExternalRoutePath> = emptyList(),
    val dns: DnsSnapshot? = null,
    val failed: Boolean = false,
    val routesLoading: Boolean = false,
)

internal enum class PeerPoll(
    val waitSeconds: Int,
    private val leaseSeconds: Int,
    val readMarginSecs: Int,
) {
    LAN(waitSeconds = 5, leaseSeconds = 12, readMarginSecs = 5),
    NO_LAN(waitSeconds = 50, leaseSeconds = 120, readMarginSecs = 10);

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
// Keep hub UDP NAT mappings alive across aggressive carrier CGNAT timeouts (often 15-30 s)
// during 50 s cellular control long-polls.
internal const val CELLULAR_MAX_HUB_KEEPALIVE_SECS = 15

internal data class HubPeerSpec(
    val privateKey: String,
    val publicKey: String,
    val endpoint: Endpoint,
    val keepalive: Int,
    val allowed: List<Prefix>,
) {
    fun needsPeerReplacement(previous: HubPeerSpec?): Boolean =
        previous == null ||
            previous.privateKey != privateKey ||
            previous.publicKey != publicKey ||
            previous.endpoint != endpoint

    fun needsReachabilityReset(previous: HubPeerSpec?): Boolean =
        needsPeerReplacement(previous)

    fun toUapi(replacePeers: Boolean): String = buildString {
        appendLine("private_key=$privateKey")
        if (replacePeers) appendLine("replace_peers=true")
        appendLine("public_key=$publicKey")
        appendLine("endpoint=$endpoint")
        appendLine("persistent_keepalive_interval=$keepalive")
        if (!replacePeers) appendLine("replace_allowed_ips=true")
        allowed.forEach { appendLine("allowed_ip=$it") }
    }
}

internal fun hubPeerSpec(
    profile: Profile,
    endpoint: Endpoint,
    transport: Transport,
): HubPeerSpec {
    val peer = profile.config.hub
    val relay = profile.config.relay
    val controlIp = Ipv4.parse(profile.config.control.host)
    val allowed = when {
        relay != null -> (listOf(controlIp) + relay.hubIps).map { Prefix(it, 32) }
        profile.config.isBootstrap && profile.config.requiresEncryption -> listOf(Prefix(controlIp, 32))
        else -> peer.allowed
    }
    val keepalive = if (transport == Transport.OTHER && peer.keepalive > 0) {
        minOf(peer.keepalive, CELLULAR_MAX_HUB_KEEPALIVE_SECS)
    } else {
        peer.keepalive
    }
    return HubPeerSpec(
        privateKey = profile.privateKey,
        publicKey = peer.key,
        endpoint = endpoint,
        keepalive = keepalive,
        allowed = allowed,
    )
}

internal enum class PollFailureAction {
    RETRY_SILENTLY,
    RETRY_RECOVERING,
    FAIL_OVER_NOW,
    EXHAUSTED,
}

internal fun decidePollFailure(
    first: Boolean,
    failures: Int,
    hasAlternativeEndpoint: Boolean,
    isProtocolError: Boolean,
    nowNanos: Long,
    lanDeadlineNanos: Long,
): PollFailureAction {
    if (first && hasAlternativeEndpoint) return PollFailureAction.FAIL_OVER_NOW
    if (!first && !isProtocolError && failures == 1 &&
        nowNanos + 1_000_000_000L < lanDeadlineNanos
    ) {
        return PollFailureAction.RETRY_SILENTLY
    }
    val limit = if (first) 2 else 3
    return if (failures >= limit) PollFailureAction.EXHAUSTED else PollFailureAction.RETRY_RECOVERING
}

internal fun tunnelMtu(underlay: UnderlaySnapshot<*>): Int {
    val linkMtu = underlay.links.mtu
    if (linkMtu <= 0) {
        return if (underlay.transport == Transport.OTHER) MIN_TUNNEL_MTU else DEFAULT_TUNNEL_MTU
    }
    return (linkMtu - TUNNEL_OVERHEAD).coerceIn(MIN_TUNNEL_MTU, DEFAULT_TUNNEL_MTU)
}

private data class InterfaceConfig(
    val externalRoutes: Set<Prefix> = emptySet(),
    val osDns: OsDnsConfig = OsDnsConfig(),
    val cachedDns: DnsConfig = DnsConfig(),
    val cachedExternalCidrs: List<Prefix> = emptyList(),
)

internal class TunnelSession(
    private val service: WarrenVpnService,
    private val store: ProfileStore,
    private val pending: PendingIntent,
    private val acceptExternalRoutes: StateFlow<Boolean>,
    private val acceptDns: StateFlow<Boolean>,
    private val underlayDns: StateFlow<List<InetAddress>>,
    private val publish: (VpnStatus) -> Unit,
) {
    suspend fun run(underlay: Underlay, endpoints: HubEndpoints) = lifetime.run {
        runSession(underlay, endpoints)
    }

    private suspend fun runSession(underlay: Underlay, endpoints: HubEndpoints) = withContext(Dispatchers.IO) {
        var pendingConfig = InterfaceConfig()
        while (currentCoroutineContext().isActive) {
            val profile = store.activeProfile() ?: return@withContext
            val installedExternalRoutes = if (acceptExternalRoutes.value) pendingConfig.externalRoutes else emptySet()
            val installedDns = if (acceptDns.value) pendingConfig.osDns else OsDnsConfig()
            val initialDns = if (installedDns.enabled) pendingConfig.cachedDns else DnsConfig()
            val initialExternalCidrs = if (installedDns.enabled) pendingConfig.cachedExternalCidrs else emptyList()
            pendingConfig = runSingleInterface(
                underlay,
                endpoints,
                profile,
                installedExternalRoutes,
                installedDns,
                initialDns,
                initialExternalCidrs,
            ) ?: return@withContext
        }
    }

    private suspend fun runSingleInterface(
        underlay: Underlay,
        endpoints: HubEndpoints,
        initialProfile: Profile,
        installedExternalRoutes: Set<Prefix>,
        installedDns: OsDnsConfig,
        initialDns: DnsConfig,
        initialExternalCidrs: List<Prefix>,
    ): InterfaceConfig? {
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
        if (installedDns.enabled) {
            builder.addDnsServer(Ipv4.parse(installed.control.host).inet())
            installedDns.searchDomain?.let(builder::addSearchDomain)
        }
        val fd = checkNotNull(builder.establish()) { "VPN permission is unavailable" }.detachFd()
        check(WireGuard.open(fd, ip.bits, Ipv4.parse(installed.control.host).bits, installed.control.port))
        var rebuildConfig: InterfaceConfig? = null
        var reachedConnected = false
        try {
            bindSockets(underlay)
            var appliedDnsWire = nativeDnsConfig(
                virtualIp = installed.control.host,
                hubAllowed = installed.hub.allowed,
                dns = initialDns,
                enabled = installedDns.enabled,
                underlayDns = underlayDns.value,
                externalCidrs = initialExternalCidrs,
                underlayInterfaceName = underlay.links.interfaceName,
            )
            check(WireGuard.setDns(appliedDnsWire))
            var hubSpec = hubPeerSpec(profile, endpoints.select(profile.config.hub.endpoint), underlay.transport)
            installHub(hubSpec.toUapi(replacePeers = true), endpoints)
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
                    var latestDns: DnsSnapshot? = null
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
                                val readMargin = if (wait == 0) 10 else poll.readMarginSecs
                                val (updated, nextDeadline) = try {
                                    val reply = AgentClient.poll(
                                        profile.config,
                                        wait,
                                        underlay.lan,
                                        port,
                                        relaySession,
                                        readMarginSecs = readMargin,
                                        onForbidden = ::revoke,
                                    )
                                    val renewed = poll.renewedDeadline(requestNanos, SystemClock.elapsedRealtimeNanos())
                                        ?: run {
                                            lanDeadline = 0L
                                            throw IOException("Control reply exceeded lease")
                                        }
                                    reply to renewed
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: IOException) {
                                    if (e is AgentException && e.failure == AgentFailure.REVOKED) throw e
                                    failures++
                                    val action = decidePollFailure(
                                        first = first,
                                        failures = failures,
                                        hasAlternativeEndpoint = endpoints.hasAlternative(),
                                        isProtocolError = e is AgentException,
                                        nowNanos = SystemClock.elapsedRealtimeNanos(),
                                        lanDeadlineNanos = lanDeadline,
                                    )
                                    when (action) {
                                        PollFailureAction.RETRY_SILENTLY -> {
                                            delay(1000L)
                                            continue
                                        }
                                        PollFailureAction.RETRY_RECOVERING -> {
                                            clear()
                                            check(WireGuard.setLan(emptyLan, "", 0, ""))
                                            publish(VpnStatus(Phase.RECOVERING))
                                            delay(1000L * failures)
                                            continue
                                        }
                                        PollFailureAction.FAIL_OVER_NOW -> {
                                            clear()
                                            check(WireGuard.setLan(emptyLan, "", 0, ""))
                                            publish(VpnStatus(Phase.RECOVERING))
                                            endpoints.failed()
                                            throw e
                                        }
                                        PollFailureAction.EXHAUSTED -> {
                                            clear()
                                            check(WireGuard.setLan(emptyLan, "", 0, ""))
                                            publish(VpnStatus(Phase.RECOVERING, failed = true))
                                            endpoints.failed()
                                            throw e
                                        }
                                    }
                                }
                                if (updated == null && profile.config.isBootstrap) {
                                    // An unchanged reply cannot authorize bootstrap-only state.
                                    delay(1000)
                                    continue
                                }
                                failures = 0
                                first = false
                                lanDeadline = nextDeadline
                                if (updated != null) {
                                    profile = profile.withConfig(updated)
                                }
                                val resolvedExternalRoutes = profile.config.resolveExternalRoutes(
                                    acceptExternalRoutes.value,
                                    underlay.lan,
                                )
                                val activeSubnets = resolvedExternalRoutes.activeSubnets()
                                val nextOsDns = profile.config.desiredOsDns(acceptDns.value)
                                val baseChanged = updated != null && (
                                    updated.address != installed.address ||
                                        updated.hub.allowed != installed.hub.allowed ||
                                        updated.control != installed.control
                                    )
                                if (baseChanged ||
                                    needsOsRouteRebuild(installedExternalRoutes, activeSubnets) ||
                                    needsOsDnsRebuild(installedDns, nextOsDns)
                                ) {
                                    check(WireGuard.setLan(emptyLan, "", 0, ""))
                                    if (updated != null) store.saveConfig(profile)
                                    rebuildConfig = InterfaceConfig(
                                        activeSubnets,
                                        nextOsDns,
                                        profile.config.dns,
                                        profile.config.relay?.routes.orEmpty().map { it.cidr },
                                    )
                                    return@launch
                                }
                                val nextDnsWire = profile.config.nativeDnsConfig(
                                    acceptDns.value,
                                    underlayDns.value,
                                    underlay.links.interfaceName,
                                )
                                if (nextDnsWire != appliedDnsWire) {
                                    check(WireGuard.setDns(nextDnsWire))
                                    appliedDnsWire = nextDnsWire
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
                                val dnsSnapshot = profile.config.resolveDns(acceptDns.value)
                                val routesChanged = resolvedExternalRoutes != latestResolved || dnsSnapshot != latestDns
                                latestConfig = profile.config
                                latestPeers = peers
                                latestResolved = resolvedExternalRoutes
                                latestDns = dnsSnapshot
                                if (updated != null) {
                                    store.saveConfig(profile)
                                    val candidate = hubPeerSpec(
                                        profile,
                                        endpoints.select(profile.config.hub.endpoint),
                                        underlay.transport,
                                    )
                                    if (candidate != hubSpec) {
                                        installHub(
                                            candidate.toUapi(replacePeers = candidate.needsPeerReplacement(hubSpec)),
                                            endpoints,
                                        )
                                        if (candidate.needsReachabilityReset(hubSpec)) first = true
                                        hubSpec = candidate
                                    }
                                    installed = updated
                                }
                                if (!ready || updated != null || routesChanged) {
                                    reachedConnected = true
                                    update(profile.config, peers, resolvedExternalRoutes, dnsSnapshot)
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
                                    rebuildConfig = InterfaceConfig(
                                        nextActive,
                                        cfg.desiredOsDns(acceptDns.value),
                                        cfg.dns,
                                        cfg.relay?.routes.orEmpty().map { it.cidr },
                                    )
                                    pollJob.cancel()
                                } else if (resolved != latestResolved) {
                                    latestResolved = resolved
                                    if (ready) update(cfg, latestPeers, resolved, latestDns)
                                }
                            }
                        }
                        val dnsPrefJob = launch {
                            acceptDns.collect { accept ->
                                val cfg = latestConfig
                                if (cfg == null) {
                                    if (!accept && installedDns.enabled) {
                                        check(WireGuard.setDns("enabled=0\n"))
                                        appliedDnsWire = "enabled=0\n"
                                        rebuildConfig = InterfaceConfig(installedExternalRoutes, OsDnsConfig(), DnsConfig())
                                        pollJob.cancel()
                                    }
                                    return@collect
                                }
                                val nextOsDns = cfg.desiredOsDns(accept)
                                if (needsOsDnsRebuild(installedDns, nextOsDns)) {
                                    check(WireGuard.setLan(emptyLan, "", 0, ""))
                                    val activeSubnets = cfg.resolveExternalRoutes(acceptExternalRoutes.value, underlay.lan).activeSubnets()
                                    rebuildConfig = InterfaceConfig(
                                        activeSubnets,
                                        nextOsDns,
                                        cfg.dns,
                                        cfg.relay?.routes.orEmpty().map { it.cidr },
                                    )
                                    pollJob.cancel()
                                } else {
                                    val nextDnsWire = cfg.nativeDnsConfig(accept, underlayDns.value, underlay.links.interfaceName)
                                    if (nextDnsWire != appliedDnsWire) {
                                        check(WireGuard.setDns(nextDnsWire))
                                        appliedDnsWire = nextDnsWire
                                    }
                                    val dnsSnapshot = cfg.resolveDns(accept)
                                    if (dnsSnapshot != latestDns) {
                                        latestDns = dnsSnapshot
                                        if (ready) update(cfg, latestPeers, latestResolved, dnsSnapshot)
                                    }
                                }
                            }
                        }
                        val underlayDnsJob = launch {
                            underlayDns.collect { servers ->
                                val cfg = latestConfig
                                val nextDnsWire = if (cfg != null) {
                                    cfg.nativeDnsConfig(acceptDns.value, servers, underlay.links.interfaceName)
                                } else {
                                    nativeDnsConfig(
                                        virtualIp = installed.control.host,
                                        hubAllowed = installed.hub.allowed,
                                        dns = initialDns,
                                        enabled = installedDns.enabled && acceptDns.value,
                                        underlayDns = servers,
                                        externalCidrs = initialExternalCidrs,
                                        underlayInterfaceName = underlay.links.interfaceName,
                                    )
                                }
                                if (nextDnsWire != appliedDnsWire) {
                                    check(WireGuard.setDns(nextDnsWire))
                                    appliedDnsWire = nextDnsWire
                                }
                            }
                        }
                        pollJob.join()
                        prefJob.cancel()
                        dnsPrefJob.cancel()
                        underlayDnsJob.cancel()
                    }
                }
            }
        } finally {
            WireGuard.close()
        }
        if (rebuildConfig != null && reachedConnected) {
            publish(VpnStatus(Phase.RECOVERING))
        }
        return rebuildConfig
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
        for (fd in WireGuard.dnsSockets()) {
            if (fd < 0) continue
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
