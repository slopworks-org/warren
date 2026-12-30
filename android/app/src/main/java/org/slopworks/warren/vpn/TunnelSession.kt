package org.slopworks.warren.vpn

import android.app.PendingIntent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.ErrnoException
import android.system.OsConstants
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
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
import java.net.BindException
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
internal val TRANSIENT_SETUP_BACKOFFS_MS = longArrayOf(50L, 100L, 150L, 250L, 400L)
internal const val INTERFACE_SETTLE_WINDOW_NANOS = 2_000_000_000L
private const val VPN_READY_TIMEOUT_MS = 200L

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

private val androidTransientTunnelErrnos: Set<Int> by lazy {
    setOf(
        OsConstants.ECONNABORTED,
        OsConstants.ENETUNREACH,
        OsConstants.EADDRNOTAVAIL,
        OsConstants.EHOSTUNREACH,
        OsConstants.EACCES,
        OsConstants.EINVAL,
    )
}

internal fun isTransientTunnelSetupError(
    error: Throwable,
    transientErrnos: Set<Int> = androidTransientTunnelErrnos,
    extractErrno: (Throwable) -> Int? = { (it as? ErrnoException)?.errno },
): Boolean {
    var cur: Throwable? = error
    var depth = 0
    while (cur != null && depth++ < 8) {
        if (cur is BindException) return true
        val errno = extractErrno(cur)
        if (errno != null && errno in transientErrnos) return true
        cur = cur.cause
    }
    return false
}

internal fun transientSetupRetryDelayMs(
    first: Boolean,
    nowNanos: Long,
    interfaceChangeNanos: Long,
    transientRetries: Int,
    isTransientError: Boolean,
): Long? {
    if (!isTransientError) return null
    if (!first && nowNanos - interfaceChangeNanos > INTERFACE_SETTLE_WINDOW_NANOS) return null
    return TRANSIENT_SETUP_BACKOFFS_MS.getOrNull(transientRetries)
}

internal data class InterfaceConfig(
    val externalRoutes: Set<Prefix> = emptySet(),
    val osDns: OsDnsConfig = OsDnsConfig(),
    val cachedDns: DnsConfig = DnsConfig(),
    val cachedExternalCidrs: List<Prefix> = emptyList(),
)

internal data class ProfileIdentity(
    val server: String,
    val deviceId: ULong,
    val address: Prefix,
    val control: Endpoint,
    val hubAllowed: List<Prefix>,
) {
    companion object {
        fun of(profile: Profile): ProfileIdentity = ProfileIdentity(
            server = profile.server,
            deviceId = profile.config.deviceId,
            address = profile.config.address,
            control = profile.config.control,
            hubAllowed = profile.config.hub.allowed,
        )
    }
}

// In-memory cache of the last server-advertised OS DNS and external routes so
// reconnects build the right TUN config on Pass 1 without writing directory data to disk.
internal class WarmInterfaceCache {
    private data class Entry(
        val identity: ProfileIdentity,
        val osDns: OsDnsConfig,
        val externalRoutes: Set<Prefix>,
        val cachedDns: DnsConfig,
        val cachedExternalCidrs: List<Prefix>,
    )

    private val lock = Any()
    private var entry: Entry? = null

    fun update(profile: Profile) = synchronized(lock) {
        val cfg = profile.config
        val externalCidrs = cfg.relay?.routes.orEmpty().map { it.cidr }
        entry = Entry(
            identity = ProfileIdentity.of(profile),
            osDns = cfg.desiredOsDns(acceptDns = true),
            externalRoutes = externalCidrs.toCollection(linkedSetOf()),
            cachedDns = cfg.dns,
            cachedExternalCidrs = externalCidrs,
        )
    }

    fun seed(
        profile: Profile,
        underlayLan: List<Prefix>,
        acceptExternalRoutes: Boolean,
        acceptDns: Boolean,
    ): InterfaceConfig = synchronized(lock) {
        val current = entry ?: return InterfaceConfig()
        if (current.identity != ProfileIdentity.of(profile)) {
            entry = null
            return InterfaceConfig()
        }
        val activeRoutes = if (acceptExternalRoutes) {
            current.externalRoutes
                .filterNot { cidr -> underlayLan.any { it.overlaps(cidr) } }
                .toCollection(linkedSetOf())
        } else {
            emptySet()
        }
        val osDns = if (acceptDns) current.osDns else OsDnsConfig()
        InterfaceConfig(
            externalRoutes = activeRoutes,
            osDns = osDns,
            cachedDns = current.cachedDns,
            cachedExternalCidrs = current.cachedExternalCidrs,
        )
    }

    fun clear() = synchronized(lock) { entry = null }
}

internal class TunnelSession(
    private val service: WarrenVpnService,
    private val store: ProfileStore,
    private val pending: PendingIntent,
    private val acceptExternalRoutes: StateFlow<Boolean>,
    private val acceptDns: StateFlow<Boolean>,
    private val underlayDns: StateFlow<List<InetAddress>>,
    private val warmCache: WarmInterfaceCache = TunnelSession.warmCache,
    private val publish: (VpnStatus) -> Unit,
) {
    suspend fun run(underlay: Underlay, endpoints: HubEndpoints): Boolean = lifetime.run {
        withContext(Dispatchers.IO) {
            var pendingConfig: InterfaceConfig? = null
            while (currentCoroutineContext().isActive) {
                val profile = store.activeProfile() ?: return@withContext false
                SystemTelemetry.updateProfile(profile)
                val effectiveConfig = pendingConfig ?: warmCache.seed(
                    profile,
                    underlay.lan,
                    acceptExternalRoutes.value,
                    acceptDns.value,
                )
                val installedRoutes = if (acceptExternalRoutes.value) effectiveConfig.externalRoutes else emptySet()
                val installedDns = if (acceptDns.value) effectiveConfig.osDns else OsDnsConfig()
                pendingConfig = try {
                    runSingleInterface(
                        underlay, endpoints, profile, installedRoutes, installedDns,
                        if (installedDns.enabled) effectiveConfig.cachedDns else DnsConfig(),
                        if (installedDns.enabled) effectiveConfig.cachedExternalCidrs else emptyList(),
                    )
                } catch (e: AgentException) {
                    if (e.failure == AgentFailure.REVOKED) warmCache.clear()
                    throw e
                } ?: return@withContext true
            }
            true
        }
    }

    private fun establishInterface(
        underlay: Underlay,
        profile: Profile,
        externalRoutes: Set<Prefix>,
        osDns: OsDnsConfig,
    ): ParcelFileDescriptor {
        val cfg = profile.config
        val ip = cfg.address.ip
        val chosenMtu = tunnelMtu(underlay)
        DiagnosticsLog.i("Tunnel") {
            "establishing interface addr=${cfg.address} mtu=$chosenMtu(link=${underlay.links.mtu}) " +
                "transport=${underlay.transport} iface=${underlay.links.interfaceName} " +
                "hubRoutes=${cfg.hub.allowed.size} extRoutes=${externalRoutes.size} " +
                "osDns=${osDns.enabled}(search=${osDns.searchDomain ?: "-"})"
        }
        val builder = service.Builder()
            .setSession("Warren")
            .setMtu(chosenMtu)
            .addAddress(ip.inet(), cfg.address.bits)
            .allowFamily(OsConstants.AF_INET6)
            .setConfigureIntent(pending)
            .setUnderlyingNetworks(arrayOf(underlay.network))
            .setMetered(false)
        (cfg.hub.allowed + externalRoutes).forEach { builder.addRoute(it.network().inet(), it.bits) }
        if (osDns.enabled) {
            builder.addDnsServer(Ipv4.parse(cfg.control.host).inet())
            osDns.searchDomain?.let(builder::addSearchDomain)
        }
        return checkNotNull(builder.establish()) { "VPN permission is unavailable" }
    }

    private fun currentVpnNetwork(cm: ConnectivityManager?): Network? =
        runCatching {
            val active = cm?.activeNetwork ?: return@runCatching null
            if (cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) active else null
        }.getOrNull()

    private suspend fun awaitVpnReady(
        cm: ConnectivityManager?,
        tunnelIp: InetAddress,
        previousVpn: Network?,
        timeoutMs: Long = VPN_READY_TIMEOUT_MS,
    ) {
        if (cm == null) return
        val ready = CompletableDeferred<Unit>()
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                if (network == previousVpn) return
                if (linkProperties.linkAddresses.any { it.address == tunnelIp } && linkProperties.routes.isNotEmpty()) {
                    ready.complete(Unit)
                }
            }
        }
        val registered = runCatching {
            cm.registerNetworkCallback(request, callback)
            true
        }.getOrDefault(false)
        if (!registered) return
        val startNanos = SystemClock.elapsedRealtimeNanos()
        try {
            val settled = withTimeoutOrNull(timeoutMs) { ready.await() } != null
            val waitMs = (SystemClock.elapsedRealtimeNanos() - startNanos) / 1_000_000L
            DiagnosticsLog.d("Tunnel") { "vpn interface ready=$settled waitMs=$waitMs" }
        } finally {
            runCatching { cm.unregisterNetworkCallback(callback) }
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
        val cm = runCatching { service.getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val previousVpn = currentVpnNetwork(cm)
        val fd = establishInterface(underlay, profile, installedExternalRoutes, installedDns).detachFd()
        DiagnosticsLog.syncNative()
        check(WireGuard.open(fd, ip.bits, Ipv4.parse(installed.control.host).bits, installed.control.port))
        DiagnosticsLog.i("Tunnel") { "native engine opened fd=$fd local=$ip control=${installed.control}" }
        var rebuildConfig: InterfaceConfig? = null
        var reachedConnected = false
        var currentExternalRoutes = installedExternalRoutes
        var currentOsDns = installedDns
        var interfaceChangeNanos = SystemClock.elapsedRealtimeNanos()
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
                currentOsDns.enabled, underlayDns.value, initialExternalCidrs, underlay.links.interfaceName))
            var hubSpec = hubPeerSpec(profile, endpoints.select(profile.config.hub.endpoint), underlay.transport)
            installHub(hubSpec, replacePeers = true, endpoints = endpoints)
            val port = WireGuard.lanPort().also { check(it in 1..65535) }
            DiagnosticsLog.i("Tunnel") { "lan listen_port=$port" }
            val emptyLan = "private_key=${profile.privateKey}\nreplace_peers=true\n"
            fun clearLan() = check(WireGuard.setLan(emptyLan, "", 0, ""))
            fun applyLan(cfg: AgentConfig, peers: List<Peer>, activeSubnets: Set<Prefix>, deadline: Long) {
                val relay = cfg.relay
                val relayConfig = relay?.let { r ->
                    val server = endpoints.select(cfg.hub.endpoint).copy(port = r.port)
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
                check(WireGuard.setLan(directUapi(emptyLan, peers, relay, activeSubnets), addresses, deadline, relayConfig))
            }
            fun scheduleRebuild(subnets: Set<Prefix>, osDns: OsDnsConfig, cfg: AgentConfig? = null) {
                clearLan()
                rebuildConfig = InterfaceConfig(
                    subnets,
                    osDns,
                    cfg?.dns ?: initialDns,
                    cfg?.relay?.routes?.map { it.cidr } ?: initialExternalCidrs,
                )
            }
            fun swapInterface(nextExternalRoutes: Set<Prefix>, nextOsDns: OsDnsConfig, cfg: AgentConfig?): Boolean {
                if (cfg != null) {
                    applyDns(cfg.nativeDnsConfig(nextOsDns.enabled, underlayDns.value, underlay.links.interfaceName))
                } else if (!nextOsDns.enabled) {
                    applyDns("enabled=0\n")
                }
                val newFd = establishInterface(underlay, profile, nextExternalRoutes, nextOsDns).detachFd()
                if (!WireGuard.swapTun(newFd)) {
                    DiagnosticsLog.w("Tunnel") { "seamless TUN swap failed; falling back to full rebuild" }
                    return false
                }
                currentExternalRoutes = nextExternalRoutes
                currentOsDns = nextOsDns
                interfaceChangeNanos = SystemClock.elapsedRealtimeNanos()
                DiagnosticsLog.i("Tunnel") {
                    "swapped interface seamlessly fd=$newFd extRoutes=${nextExternalRoutes.size} " +
                        "osDns=${nextOsDns.enabled}(search=${nextOsDns.searchDomain ?: "-"})"
                }
                return true
            }
            clearLan()
            awaitVpnReady(cm, ip.inet(), previousVpn)
            interfaceChangeNanos = SystemClock.elapsedRealtimeNanos()
            // Serialize publication with LAN replacement and TUN swaps so the ticker cannot publish obsolete proof.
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
                    var lanDeadline = 0L
                    fun resetToRecovering(failed: Boolean = false) {
                        lanDeadline = 0L
                        clear()
                        clearLan()
                        publish(VpnStatus(Phase.RECOVERING, failed = failed))
                    }
                    coroutineScope {
                        val pollJob = launch {
                            var first = true
                            var failures = 0
                            var transientSetupRetries = 0
                            val poll = if (underlay.lan.isEmpty()) PeerPoll.NO_LAN else PeerPoll.LAN
                            while (currentCoroutineContext().isActive) {
                                val before = SystemClock.elapsedRealtime()
                                val requestNanos = SystemClock.elapsedRealtimeNanos()
                                val wait = if (first || failures > 0) 0 else poll.waitWithinLease(requestNanos, lanDeadline)
                                val readMargin = if (wait == 0) 10 else poll.readMarginSecs
                                val (updated, nextDeadline) = try {
                                    val reply = AgentClient.poll(profile.config, wait, underlay.lan, port,
                                        relaySession, readMarginSecs = readMargin, onForbidden = {
                                            warmCache.clear()
                                            revoke()
                                        })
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
                                    if (e is AgentException && e.failure == AgentFailure.REVOKED) {
                                        warmCache.clear()
                                        throw e
                                    }
                                    val nowNanos = SystemClock.elapsedRealtimeNanos()
                                    val transientDelay = transientSetupRetryDelayMs(
                                        first = first,
                                        nowNanos = nowNanos,
                                        interfaceChangeNanos = interfaceChangeNanos,
                                        transientRetries = transientSetupRetries,
                                        isTransientError = e !is AgentException && isTransientTunnelSetupError(e),
                                    )
                                    if (transientDelay != null) {
                                        transientSetupRetries++
                                        DiagnosticsLog.i("Tunnel") {
                                            "retrying transient tunnel-setup error in ${transientDelay}ms " +
                                                "(attempt=$transientSetupRetries/${TRANSIENT_SETUP_BACKOFFS_MS.size}): " +
                                                "${e.javaClass.simpleName}: ${e.message}"
                                        }
                                        delay(transientDelay)
                                        continue
                                    }
                                    failures++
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
                                            if (reachedConnected) {
                                                resetToRecovering()
                                            } else {
                                                lanDeadline = 0L
                                                clear()
                                                clearLan()
                                            }
                                            endpoints.failed()
                                            val nextSpec = hubPeerSpec(profile, endpoints.select(profile.config.hub.endpoint), underlay.transport)
                                            installHub(nextSpec, replacePeers = true, endpoints = endpoints)
                                            hubSpec = nextSpec
                                            failures = 0
                                            transientSetupRetries = 0
                                            first = true
                                            continue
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
                                transientSetupRetries = 0
                                first = false
                                lanDeadline = nextDeadline
                                if (updated != null) {
                                    profile = profile.withConfig(updated)
                                    store.saveConfig(profile)
                                    SystemTelemetry.updateProfile(profile)
                                    warmCache.update(profile)
                                }
                                val resolvedExternalRoutes = profile.config.resolveExternalRoutes(acceptExternalRoutes.value, underlay.lan)
                                val activeSubnets = resolvedExternalRoutes.activeSubnets()
                                val nextOsDns = profile.config.desiredOsDns(acceptDns.value)
                                val baseChanged = updated != null && (updated.address != installed.address ||
                                    updated.hub.allowed != installed.hub.allowed || updated.control != installed.control)
                                if (baseChanged) {
                                    DiagnosticsLog.i("Tunnel") {
                                        "scheduling interface rebuild baseChanged=true " +
                                            "extRoutesChanged=${currentExternalRoutes != activeSubnets} " +
                                            "osDnsChanged=${currentOsDns != nextOsDns}"
                                    }
                                    scheduleRebuild(activeSubnets, nextOsDns, profile.config)
                                    return@launch
                                }
                                if (currentExternalRoutes != activeSubnets || currentOsDns != nextOsDns) {
                                    DiagnosticsLog.i("Tunnel") {
                                        "swapping interface in-place extRoutesChanged=${currentExternalRoutes != activeSubnets} " +
                                            "osDnsChanged=${currentOsDns != nextOsDns}"
                                    }
                                    if (!swapInterface(activeSubnets, nextOsDns, profile.config)) {
                                        scheduleRebuild(activeSubnets, nextOsDns, profile.config)
                                        return@launch
                                    }
                                }
                                applyDns(profile.config.nativeDnsConfig(acceptDns.value, underlayDns.value, underlay.links.interfaceName))
                                val peers = profile.config.eligibleLan(underlay.lan)
                                applyLan(profile.config, peers, activeSubnets, lanDeadline)
                                val dnsSnapshot = profile.config.resolveDns(acceptDns.value)
                                val routesChanged = resolvedExternalRoutes != latestResolved || dnsSnapshot != latestDns
                                latestConfig = profile.config
                                latestPeers = peers
                                latestResolved = resolvedExternalRoutes
                                latestDns = dnsSnapshot
                                if (updated != null) {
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
                            acceptExternalRoutes.collect { accept ->
                                val cfg = latestConfig
                                if (cfg == null) {
                                    if (!accept && currentExternalRoutes.isNotEmpty()) {
                                        if (!swapInterface(emptySet(), currentOsDns, null)) {
                                            scheduleRebuild(emptySet(), currentOsDns)
                                            pollJob.cancel()
                                        }
                                    }
                                    return@collect
                                }
                                val resolved = cfg.resolveExternalRoutes(accept, underlay.lan)
                                val nextActive = resolved.activeSubnets()
                                if (currentExternalRoutes != nextActive) {
                                    if (!accept && lanDeadline > 0L) {
                                        applyLan(cfg, latestPeers, nextActive, lanDeadline)
                                    }
                                    if (!swapInterface(nextActive, cfg.desiredOsDns(acceptDns.value), cfg)) {
                                        DiagnosticsLog.i("Tunnel") { "rebuilding interface after acceptExternalRoutes=$accept" }
                                        scheduleRebuild(nextActive, cfg.desiredOsDns(acceptDns.value), cfg)
                                        pollJob.cancel()
                                    } else {
                                        if (accept && lanDeadline > 0L) {
                                            applyLan(cfg, latestPeers, nextActive, lanDeadline)
                                        }
                                        latestResolved = resolved
                                        if (lanDeadline > 0L) update(cfg, latestPeers, resolved, latestDns)
                                    }
                                } else if (resolved != latestResolved) {
                                    latestResolved = resolved
                                    if (lanDeadline > 0L) update(cfg, latestPeers, resolved, latestDns)
                                }
                            }
                        }
                        val dnsPrefJob = launch {
                            acceptDns.collect { accept ->
                                val cfg = latestConfig
                                if (cfg == null) {
                                    if (!accept && currentOsDns.enabled) {
                                        applyDns("enabled=0\n")
                                        if (!swapInterface(currentExternalRoutes, OsDnsConfig(), null)) {
                                            scheduleRebuild(currentExternalRoutes, OsDnsConfig())
                                            pollJob.cancel()
                                        }
                                    }
                                    return@collect
                                }
                                val nextOsDns = cfg.desiredOsDns(accept)
                                if (currentOsDns != nextOsDns) {
                                    if (!swapInterface(currentExternalRoutes, nextOsDns, cfg)) {
                                        DiagnosticsLog.i("Tunnel") { "rebuilding interface after acceptDns=$accept" }
                                        val activeSubnets = cfg.resolveExternalRoutes(acceptExternalRoutes.value, underlay.lan).activeSubnets()
                                        scheduleRebuild(activeSubnets, nextOsDns, cfg)
                                        pollJob.cancel()
                                    } else {
                                        val dnsSnapshot = cfg.resolveDns(accept)
                                        latestDns = dnsSnapshot
                                        if (lanDeadline > 0L) update(cfg, latestPeers, latestResolved, dnsSnapshot)
                                    }
                                } else {
                                    applyDns(cfg.nativeDnsConfig(accept, underlayDns.value, underlay.links.interfaceName))
                                    val dnsSnapshot = cfg.resolveDns(accept)
                                    if (dnsSnapshot != latestDns) {
                                        latestDns = dnsSnapshot
                                        if (lanDeadline > 0L) update(cfg, latestPeers, latestResolved, dnsSnapshot)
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
                                            currentOsDns.enabled && acceptDns.value, servers, initialExternalCidrs,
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
        val warmCache = WarmInterfaceCache()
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
