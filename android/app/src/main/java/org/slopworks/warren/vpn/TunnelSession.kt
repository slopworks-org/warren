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
import org.slopworks.warren.agent.RelayConfig
import org.slopworks.warren.diag.DiagnosticsLog
import org.slopworks.warren.diag.SystemTelemetry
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
internal const val CELLULAR_MAX_HUB_KEEPALIVE_SECS = 15

internal data class HubPeerSpec(
    val privateKey: String,
    val publicKey: String,
    val endpoint: Endpoint,
    val keepalive: Int,
    val allowed: List<Prefix>,
) {
    fun needsPeerReplacement(previous: HubPeerSpec?): Boolean =
        previous == null || previous.privateKey != privateKey || previous.publicKey != publicKey || previous.endpoint != endpoint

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

internal fun hubPeerSpec(profile: Profile, endpoint: Endpoint, transport: Transport): HubPeerSpec {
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
    } else peer.keepalive
    return HubPeerSpec(profile.privateKey, peer.key, endpoint, keepalive, allowed)
}

internal enum class PollFailureAction { RETRY_SILENTLY, RETRY_RECOVERING, FAIL_OVER_NOW, EXHAUSTED }

internal fun decidePollFailure(
    first: Boolean,
    failures: Int,
    hasAlternativeEndpoint: Boolean,
    isProtocolError: Boolean,
    nowNanos: Long,
    lanDeadlineNanos: Long,
): PollFailureAction {
    if (first && hasAlternativeEndpoint) return PollFailureAction.FAIL_OVER_NOW
    if (!first && !isProtocolError && failures == 1 && nowNanos + 1_000_000_000L < lanDeadlineNanos) {
        return PollFailureAction.RETRY_SILENTLY
    }
    return if (failures >= if (first) 2 else 3) PollFailureAction.EXHAUSTED else PollFailureAction.RETRY_RECOVERING
}

internal fun tunnelMtu(underlay: UnderlaySnapshot<*>): Int {
    val linkMtu = underlay.links.mtu
    if (linkMtu <= 0) return if (underlay.transport == Transport.OTHER) MIN_TUNNEL_MTU else DEFAULT_TUNNEL_MTU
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
        withContext(Dispatchers.IO) {
            var pendingConfig = InterfaceConfig()
            while (currentCoroutineContext().isActive) {
                val profile = store.activeProfile() ?: return@withContext
                SystemTelemetry.updateProfile(profile)
                val installedRoutes = if (acceptExternalRoutes.value) pendingConfig.externalRoutes else emptySet()
                val installedDns = if (acceptDns.value) pendingConfig.osDns else OsDnsConfig()
                pendingConfig = runSingleInterface(
                    underlay, endpoints, profile, installedRoutes, installedDns,
                    if (installedDns.enabled) pendingConfig.cachedDns else DnsConfig(),
                    if (installedDns.enabled) pendingConfig.cachedExternalCidrs else emptyList(),
                ) ?: return@withContext
            }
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
        val relaySession = java.util.UUID.randomUUID().toString().replace("-", "")
        val chosenMtu = tunnelMtu(underlay)
        DiagnosticsLog.i("Tunnel") {
            "establishing interface addr=${profile.config.address} mtu=$chosenMtu(link=${underlay.links.mtu}) " +
                "transport=${underlay.transport} iface=${underlay.links.interfaceName} " +
                "hubRoutes=${profile.config.hub.allowed.size} extRoutes=${installedExternalRoutes.size} " +
                "osDns=${installedDns.enabled}(search=${installedDns.searchDomain ?: "-"})"
        }
        val builder = service.Builder()
            .setSession("Warren")
            .setMtu(chosenMtu)
            .addAddress(ip.inet(), profile.config.address.bits)
            .allowFamily(OsConstants.AF_INET6)
            .setConfigureIntent(pending)
            .setUnderlyingNetworks(arrayOf(underlay.network))
            .setMetered(false)
        (profile.config.hub.allowed + installedExternalRoutes).forEach { builder.addRoute(it.network().inet(), it.bits) }
        if (installedDns.enabled) {
            builder.addDnsServer(Ipv4.parse(installed.control.host).inet())
            installedDns.searchDomain?.let(builder::addSearchDomain)
        }
        val fd = checkNotNull(builder.establish()) { "VPN permission is unavailable" }.detachFd()
        DiagnosticsLog.syncNative()
        check(WireGuard.open(fd, ip.bits, Ipv4.parse(installed.control.host).bits, installed.control.port))
        DiagnosticsLog.i("Tunnel") { "native engine opened fd=$fd local=$ip control=${installed.control}" }
        var rebuildConfig: InterfaceConfig? = null
        var reachedConnected = false
        try {
            bindSockets(underlay)
            var appliedDnsWire = ""
            fun applyDns(wire: String) {
                if (wire != appliedDnsWire) {
                    DiagnosticsLog.d("Tunnel") {
                        "applying native DNS config enabled=${wire.contains("enabled=1")} lines=${wire.count { it == '\n' }}"
                    }
                    check(WireGuard.setDns(wire))
                    appliedDnsWire = wire
                }
            }
            applyDns(nativeDnsConfig(installed.control.host, installed.hub.allowed, initialDns,
                installedDns.enabled, underlayDns.value, initialExternalCidrs, underlay.links.interfaceName))
            var hubSpec = hubPeerSpec(profile, endpoints.select(profile.config.hub.endpoint), underlay.transport)
            installHub(hubSpec, replacePeers = true, endpoints = endpoints)
            val port = WireGuard.lanPort().also { check(it in 1..65535) }
            DiagnosticsLog.i("Tunnel") { "lan listen_port=$port" }
            val emptyLan = "private_key=${profile.privateKey}\nreplace_peers=true\n"
            fun clearLan() = check(WireGuard.setLan(emptyLan, "", 0, ""))
            fun scheduleRebuild(subnets: Set<Prefix>, osDns: OsDnsConfig, cfg: AgentConfig? = null) {
                clearLan()
                rebuildConfig = InterfaceConfig(subnets, osDns, cfg?.dns ?: DnsConfig(),
                    cfg?.relay?.routes.orEmpty().map { it.cidr })
            }
            clearLan()
            // Serialize publication with LAN replacement so the ticker cannot publish obsolete proof.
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
                    fun resetToRecovering(failed: Boolean = false) {
                        clear()
                        clearLan()
                        publish(VpnStatus(Phase.RECOVERING, failed = failed))
                    }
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
                                    val reply = AgentClient.poll(profile.config, wait, underlay.lan, port,
                                        relaySession, readMarginSecs = readMargin, onForbidden = ::revoke)
                                    val elapsedMs = SystemClock.elapsedRealtime() - before
                                    val nowNanos = SystemClock.elapsedRealtimeNanos()
                                    val renewed = poll.renewedDeadline(requestNanos, nowNanos)
                                        ?: run { lanDeadline = 0L; throw IOException("Control reply exceeded lease") }
                                    DiagnosticsLog.d("Tunnel") {
                                        "poll ok updated=${updatedLabel(reply)} wait=$wait elapsedMs=$elapsedMs " +
                                            "leaseMs=${(renewed - nowNanos) / 1_000_000L}"
                                    }
                                    reply to renewed
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (e: IOException) {
                                    if (e is AgentException && e.failure == AgentFailure.REVOKED) throw e
                                    failures++
                                    val nowNanos = SystemClock.elapsedRealtimeNanos()
                                    val action = decidePollFailure(first, failures, endpoints.hasAlternative(),
                                        e is AgentException, nowNanos, lanDeadline)
                                    DiagnosticsLog.w("Tunnel", e) {
                                        "poll failed first=$first failures=$failures action=$action " +
                                            "hasAlt=${endpoints.hasAlternative()} leaseRemMs=${(lanDeadline - nowNanos) / 1_000_000L}"
                                    }
                                    when (action) {
                                        PollFailureAction.RETRY_SILENTLY -> { delay(1000L); continue }
                                        PollFailureAction.RETRY_RECOVERING -> {
                                            resetToRecovering()
                                            delay(1000L * failures)
                                            continue
                                        }
                                        PollFailureAction.FAIL_OVER_NOW -> {
                                            resetToRecovering(); endpoints.failed(); throw e
                                        }
                                        PollFailureAction.EXHAUSTED -> {
                                            resetToRecovering(failed = true); endpoints.failed(); throw e
                                        }
                                    }
                                }
                                if (updated == null && profile.config.isBootstrap) {
                                    delay(1000)
                                    continue
                                }
                                failures = 0
                                first = false
                                lanDeadline = nextDeadline
                                if (updated != null) profile = profile.withConfig(updated)
                                val resolvedExternalRoutes = profile.config.resolveExternalRoutes(acceptExternalRoutes.value, underlay.lan)
                                val activeSubnets = resolvedExternalRoutes.activeSubnets()
                                val nextOsDns = profile.config.desiredOsDns(acceptDns.value)
                                val baseChanged = updated != null && (updated.address != installed.address ||
                                    updated.hub.allowed != installed.hub.allowed || updated.control != installed.control)
                                if (baseChanged || installedExternalRoutes != activeSubnets || installedDns != nextOsDns) {
                                    DiagnosticsLog.i("Tunnel") {
                                        "scheduling interface rebuild baseChanged=$baseChanged " +
                                            "extRoutesChanged=${installedExternalRoutes != activeSubnets} " +
                                            "osDnsChanged=${installedDns != nextOsDns}"
                                    }
                                    if (updated != null) {
                                        store.saveConfig(profile)
                                        SystemTelemetry.updateProfile(profile)
                                    }
                                    scheduleRebuild(activeSubnets, nextOsDns, profile.config)
                                    return@launch
                                }
                                applyDns(profile.config.nativeDnsConfig(acceptDns.value, underlayDns.value, underlay.links.interfaceName))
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
                                val addresses = (peers.map { it.allowed.single().ip } + relay?.peers.orEmpty().map { it.address }).joinToString("\n")
                                check(WireGuard.setLan(directUapi(emptyLan, peers, relay, activeSubnets), addresses, lanDeadline, relayConfig))
                                val dnsSnapshot = profile.config.resolveDns(acceptDns.value)
                                val routesChanged = resolvedExternalRoutes != latestResolved || dnsSnapshot != latestDns
                                latestConfig = profile.config
                                latestPeers = peers
                                latestResolved = resolvedExternalRoutes
                                latestDns = dnsSnapshot
                                if (updated != null) {
                                    store.saveConfig(profile)
                                    SystemTelemetry.updateProfile(profile)
                                    val candidate = hubPeerSpec(profile, endpoints.select(profile.config.hub.endpoint), underlay.transport)
                                    if (candidate != hubSpec) {
                                        val replace = candidate.needsPeerReplacement(hubSpec)
                                        installHub(candidate, replacePeers = replace, endpoints = endpoints)
                                        if (replace) first = true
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
                                if (installedExternalRoutes != nextActive) {
                                    DiagnosticsLog.i("Tunnel") { "rebuilding interface after acceptExternalRoutes=$accept" }
                                    scheduleRebuild(nextActive, cfg.desiredOsDns(acceptDns.value), cfg)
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
                                        applyDns("enabled=0\n")
                                        rebuildConfig = InterfaceConfig(installedExternalRoutes, OsDnsConfig(), DnsConfig())
                                        pollJob.cancel()
                                    }
                                    return@collect
                                }
                                val nextOsDns = cfg.desiredOsDns(accept)
                                if (installedDns != nextOsDns) {
                                    DiagnosticsLog.i("Tunnel") { "rebuilding interface after acceptDns=$accept" }
                                    val activeSubnets = cfg.resolveExternalRoutes(acceptExternalRoutes.value, underlay.lan).activeSubnets()
                                    scheduleRebuild(activeSubnets, nextOsDns, cfg)
                                    pollJob.cancel()
                                } else {
                                    applyDns(cfg.nativeDnsConfig(accept, underlayDns.value, underlay.links.interfaceName))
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
                                applyDns(
                                    cfg?.nativeDnsConfig(acceptDns.value, servers, underlay.links.interfaceName)
                                        ?: nativeDnsConfig(installed.control.host, installed.hub.allowed, initialDns,
                                            installedDns.enabled && acceptDns.value, servers, initialExternalCidrs,
                                            underlay.links.interfaceName),
                                )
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
            if (DiagnosticsLog.isEnabled) {
                DiagnosticsLog.drainNativeLogsBlocking()
            }
            WireGuard.close()
            if (DiagnosticsLog.isEnabled) {
                DiagnosticsLog.drainNativeLogsBlocking()
            }
        }
        if (rebuildConfig != null && reachedConnected) publish(VpnStatus(Phase.RECOVERING))
        return rebuildConfig
    }

    companion object {
        val lifetime = TunnelLifetime()
    }

    private fun bindSockets(underlay: Underlay) {
        fun protectAndBind(label: String, fd: Int) {
            check(service.protect(fd)) { "VpnService.protect failed for $label (fd=$fd)" }
            ParcelFileDescriptor.fromFd(fd).use { underlay.network.bindSocket(it.fileDescriptor) }
            DiagnosticsLog.d("Tunnel") { "bound socket $label fd=$fd to net=${underlay.network}" }
        }
        for (mesh in listOf(false, true)) for (ipv6 in listOf(false, true)) {
            val label = "${if (mesh) "mesh" else "hub"}-${if (ipv6) "v6" else "v4"}"
            val fd = WireGuard.socket(mesh, ipv6)
            if (fd < 0) {
                DiagnosticsLog.d("Tunnel") { "socket $label unavailable (fd=$fd)" }
                if (!ipv6) error("WireGuard socket unavailable")
                continue
            }
            protectAndBind(label, fd)
        }
        WireGuard.dnsSockets().forEachIndexed { idx, fd ->
            val label = if (idx == 0) "dns-v4" else "dns-v6"
            if (fd >= 0) protectAndBind(label, fd)
            else DiagnosticsLog.d("Tunnel") { "socket $label unavailable (fd=$fd)" }
        }
    }

    private fun installHub(spec: HubPeerSpec, replacePeers: Boolean, endpoints: HubEndpoints) {
        DiagnosticsLog.i("Tunnel") {
            "installHub ep=${spec.endpoint} ka=${spec.keepalive}s allowed=${spec.allowed.size} replacePeers=$replacePeers"
        }
        if (!WireGuard.setHub(spec.toUapi(replacePeers = replacePeers))) {
            DiagnosticsLog.e("Tunnel") { "WireGuard rejected hub configuration ep=${spec.endpoint}" }
            endpoints.failed()
            error("WireGuard rejected hub configuration")
        }
    }

    private fun updatedLabel(reply: AgentConfig?): String =
        if (reply == null) "no(304)" else "yes(v=${reply.version},lan=${reply.lan.size},relayPeers=${reply.relay?.peers?.size ?: 0})"
}

internal fun directUapi(
    emptyLan: String,
    peers: List<Peer>,
    relay: RelayConfig?,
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
        p.subnets.filter { it in activeSubnets }.forEach { appendLine("allowed_ip=$it") }
        appendLine("persistent_keepalive_interval=${p.keepalive}")
    }
}
