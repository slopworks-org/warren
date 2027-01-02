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
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOf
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
import org.slopworks.warren.agent.ExitNode
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import org.slopworks.warren.agent.RelayConfig
import org.slopworks.warren.agent.isRoutableWanIp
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
    val exitNodes: List<ExitNode> = emptyList(),
    val exitNodeState: ExitNodeState = ExitNodeState.Off,
)

internal enum class PeerPoll(
    val waitSeconds: Int,
    private val leaseSeconds: Int,
    val readMarginSecs: Int,
) {
    LAN(waitSeconds = 20, leaseSeconds = 60, readMarginSecs = 10),
    NO_LAN(waitSeconds = 50, leaseSeconds = 120, readMarginSecs = 10);

    private val leaseNanos: Long get() = leaseSeconds * 1_000_000_000L

    // Both 200 and 304 renew the lease. Bound it to the request so a reply
    // delivered after suspend cannot revive a stale authorization.
    fun renewedDeadline(startNanos: Long, receivedNanos: Long): Long? =
        (startNanos + leaseNanos).takeIf { receivedNanos < it }

    // Cap an existing deadline to this mode's lease when switching to a
    // shorter-lease mode (e.g. NO_LAN -> LAN), without extending past the
    // original request-bounded renewal.
    fun capDeadline(deadlineNanos: Long, nowNanos: Long): Long =
        minOf(deadlineNanos, nowNanos + leaseNanos)

    // Half a lease covers a normal poll and its network overhead. After a
    // longer scheduling delay, ask for confirmation immediately.
    fun waitWithinLease(now: Long, deadline: Long): Int =
        if (deadline - now >= leaseNanos / 2) waitSeconds else 0
}

internal fun selectPeerPoll(config: AgentConfig?, underlayLan: List<Prefix>): PeerPoll {
    if (underlayLan.isEmpty() || config == null) return PeerPoll.NO_LAN
    if (config.eligibleLan(underlayLan).isNotEmpty()) return PeerPoll.LAN
    val hasRelayLanPeer = config.relay?.peers.orEmpty().any { peer ->
        val direct = peer.direct ?: return@any false
        val ipv4 = runCatching { Ipv4.parse(direct.host) }.getOrNull() ?: return@any false
        ipv4.isPrivate && underlayLan.any { it.contains(ipv4) && it.ip != ipv4 }
    }
    return if (hasRelayLanPeer) PeerPoll.LAN else PeerPoll.NO_LAN
}

internal const val DEFAULT_TUNNEL_MTU = 1376
internal const val MIN_TUNNEL_MTU = 1280
// IPv6 (40) + UDP (8) + relay envelope (32) + WireGuard data header/tag (32) + padding (12).
private const val TUNNEL_OVERHEAD = 124
internal const val CELLULAR_MAX_HUB_KEEPALIVE_SECS = 15
internal const val SCREEN_OFF_HUB_KEEPALIVE_SECS = 45
internal val TRANSIENT_SETUP_BACKOFFS_MS = longArrayOf(50L, 100L, 150L, 250L, 400L)
internal const val INTERFACE_SETTLE_WINDOW_NANOS = 2_000_000_000L
private const val VPN_READY_TIMEOUT_MS = 200L
// Dummy ULA address outside probePrefix (fd77:6172:7265:6e00::/96) in probe.go
// so all IPv6 traffic enters TUN and is rejected cleanly when exit mode is active.
private const val EXIT_IPV6_DUMMY_ADDRESS = "fd77:6172:7265:6e00:1::2"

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

internal fun hubPeerSpec(
    profile: Profile,
    endpoint: Endpoint,
    transport: Transport,
    interactive: Boolean = true,
): HubPeerSpec {
    val peer = profile.config.hub
    val relay = profile.config.relay
    val controlIp = Ipv4.parse(profile.config.control.host)
    val allowed = when {
        relay != null -> (listOf(controlIp) + relay.hubIps).map { Prefix(it, 32) }
        profile.config.isBootstrap && profile.config.requiresEncryption -> listOf(Prefix(controlIp, 32))
        else -> peer.allowed
    }
    val keepalive = when {
        peer.keepalive <= 0 -> 0
        !interactive -> maxOf(peer.keepalive, SCREEN_OFF_HUB_KEEPALIVE_SECS)
        transport == Transport.OTHER -> minOf(peer.keepalive, CELLULAR_MAX_HUB_KEEPALIVE_SECS)
        else -> peer.keepalive
    }
    return HubPeerSpec(profile.privateKey, peer.key, endpoint, keepalive, allowed)
}

internal fun inPlaceHubKeepaliveUpdate(
    current: HubPeerSpec,
    profile: Profile,
    endpoint: Endpoint,
    transport: Transport,
    interactive: Boolean,
): HubPeerSpec? {
    val candidate = hubPeerSpec(profile, endpoint, transport, interactive)
    return candidate.takeIf { it != current && !it.needsPeerReplacement(current) }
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

internal data class TunRouteConfig(
    val externalRoutes: Set<Prefix> = emptySet(),
    val exitRoutes: List<Prefix> = emptyList(),
    val ipv6Blackhole: Boolean = false,
    val osDns: OsDnsConfig = OsDnsConfig(),
)

internal fun AgentConfig.desiredTunConfig(
    acceptExternalRoutes: Boolean,
    acceptDns: Boolean,
    exitSelected: Boolean,
    exitAllowLan: Boolean,
    underlayLan: List<Prefix>,
    activeSubnets: Set<Prefix> = resolveExternalRoutes(acceptExternalRoutes, underlayLan).activeSubnets(),
): TunRouteConfig = TunRouteConfig(
    externalRoutes = activeSubnets,
    exitRoutes = exitIpv4Routes(exitSelected, exitAllowLan, underlayLan, hub.allowed + activeSubnets),
    ipv6Blackhole = exitSelected,
    osDns = desiredOsDns(acceptDns, exitSelected),
)

internal data class InterfaceConfig(
    val externalRoutes: Set<Prefix> = emptySet(),
    val osDns: OsDnsConfig = OsDnsConfig(),
    val cachedDns: DnsConfig = DnsConfig(),
    val cachedExternalCidrs: List<Prefix> = emptyList(),
    val exitRoutes: List<Prefix> = emptyList(),
    val ipv6Blackhole: Boolean = false,
    val cachedExitDns: List<String> = emptyList(),
) {
    fun tunRouteConfig(): TunRouteConfig = TunRouteConfig(externalRoutes, exitRoutes, ipv6Blackhole, osDns)
}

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

// In-memory cache of the last server-advertised OS DNS, exit DNS, and external routes so
// reconnects build the right TUN config on Pass 1 without writing directory data to disk.
internal class WarmInterfaceCache {
    private data class Entry(
        val identity: ProfileIdentity,
        val osDns: OsDnsConfig,
        val externalRoutes: Set<Prefix>,
        val cachedDns: DnsConfig,
        val cachedExternalCidrs: List<Prefix>,
        val cachedExitDns: List<String>,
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
            cachedExitDns = cfg.exitDns,
        )
    }

    fun seed(
        profile: Profile,
        underlayLan: List<Prefix>,
        acceptExternalRoutes: Boolean,
        acceptDns: Boolean,
        exitSelected: Boolean = false,
        exitAllowLan: Boolean = false,
    ): InterfaceConfig = synchronized(lock) {
        val current = entry
        if (current == null || current.identity != ProfileIdentity.of(profile)) {
            if (current != null) entry = null
            if (!exitSelected) return InterfaceConfig()
            return InterfaceConfig(
                osDns = OsDnsConfig(enabled = true),
                exitRoutes = exitIpv4Routes(true, exitAllowLan, underlayLan, profile.config.hub.allowed),
                ipv6Blackhole = true,
            )
        }
        val activeRoutes = if (acceptExternalRoutes) {
            current.externalRoutes
                .filterNot { cidr -> underlayLan.any { it.overlaps(cidr) } }
                .toCollection(linkedSetOf())
        } else {
            emptySet()
        }
        val privateOsDns = if (acceptDns) current.osDns else OsDnsConfig()
        val osDns = OsDnsConfig(
            enabled = privateOsDns.enabled || exitSelected,
            searchDomain = privateOsDns.searchDomain,
        )
        val exitRoutes = exitIpv4Routes(exitSelected, exitAllowLan, underlayLan, profile.config.hub.allowed + activeRoutes)
        InterfaceConfig(
            externalRoutes = activeRoutes,
            osDns = osDns,
            cachedDns = current.cachedDns,
            cachedExternalCidrs = current.cachedExternalCidrs,
            exitRoutes = exitRoutes,
            ipv6Blackhole = exitSelected,
            cachedExitDns = current.cachedExitDns,
        )
    }

    fun clear() = synchronized(lock) { entry = null }
}

internal data class NativeExitState(
    val selected: Boolean,
    val gatewayIp: String?,
) {
    val available: Boolean get() = gatewayIp != null
}

internal fun resolveNativeExitState(
    selectedExitNode: String,
    config: AgentConfig?,
    hasLiveLanLease: Boolean,
): NativeExitState {
    val selected = selectedExitNode.isNotEmpty()
    if (!selected || !hasLiveLanLease || config == null) {
        return NativeExitState(selected = selected, gatewayIp = null)
    }
    val gw = (resolveExitNode(selectedExitNode, config.exitNodes) as? ExitNodeState.Active)?.node?.overlayIp
    return NativeExitState(selected = true, gatewayIp = gw)
}

internal class NativeExitDnsController(
    private val setDns: (String) -> Boolean,
    private val setExit: (String, Boolean) -> Boolean,
) {
    private var appliedDnsWire = ""
    private var appliedExitGw: String? = null
    private var appliedExitSelected: Boolean? = null

    fun applyDns(wire: String) {
        if (wire != appliedDnsWire) {
            DiagnosticsLog.d("Tunnel") {
                "applying native DNS config enabled=${wire.contains("enabled=1")} lines=${wire.count { it == '\n' }}"
            }
            check(setDns(wire))
            appliedDnsWire = wire
        }
    }

    fun applyExit(gw: String, selected: Boolean) {
        if (appliedExitGw != gw || appliedExitSelected != selected) {
            DiagnosticsLog.i("Tunnel") { "applying native exit selected=$selected gw=${gw.ifEmpty { "none" }}" }
            check(setExit(gw, selected))
            appliedExitGw = gw
            appliedExitSelected = selected
        }
    }

    fun resetToRecovering(
        exitSelected: Boolean,
        recoveringDnsWire: () -> String,
        clearLan: () -> Unit,
    ) {
        // Mark exit DNS unavailable before tearing down LAN peers so queries
        // during recovery fail closed immediately without tripping the breaker.
        if (exitSelected) {
            applyDns(recoveringDnsWire())
        }
        clearLan()
        applyExit("", exitSelected)
    }
}

internal class NativeInteractiveController(
    private val setInteractive: (Boolean) -> Unit,
) {
    private var lastApplied: Boolean? = null

    fun apply(interactive: Boolean) {
        if (lastApplied == interactive) return
        DiagnosticsLog.d("Tunnel") { "applying native interactive=$interactive" }
        lastApplied = interactive
        setInteractive(interactive)
    }
}

internal fun applyInteractiveUpdate(
    interactive: Boolean,
    rebuilding: Boolean,
    nativeInteractive: NativeInteractiveController,
    currentHub: HubPeerSpec,
    profile: Profile,
    transport: Transport,
    installHub: (HubPeerSpec) -> Unit,
): HubPeerSpec {
    if (rebuilding) return currentHub
    nativeInteractive.apply(interactive)
    val candidate = inPlaceHubKeepaliveUpdate(
        current = currentHub,
        profile = profile,
        endpoint = currentHub.endpoint,
        transport = transport,
        interactive = interactive,
    )
    if (candidate != null) {
        installHub(candidate)
        return candidate
    }
    return currentHub
}

private data class PrefSnapshot(
    val acceptExternalRoutes: Boolean,
    val acceptDns: Boolean,
    val selectedExitNode: String,
    val exitAllowLan: Boolean,
)

internal class TunnelSession(
    private val service: WarrenVpnService,
    private val store: ProfileStore,
    private val pending: PendingIntent,
    private val acceptExternalRoutes: StateFlow<Boolean>,
    private val acceptDns: StateFlow<Boolean>,
    private val underlayDns: StateFlow<List<InetAddress>>,
    private val selectedExitNode: StateFlow<String> = MutableStateFlow(""),
    private val exitAllowLan: StateFlow<Boolean> = MutableStateFlow(false),
    private val warmCache: WarmInterfaceCache = TunnelSession.warmCache,
    private val observePaths: Flow<Boolean> = flowOf(true),
    private val isInteractive: StateFlow<Boolean> = MutableStateFlow(true),
    private val publish: (VpnStatus) -> Unit,
) {
    suspend fun run(underlay: Underlay, endpoints: HubEndpoints): Boolean = lifetime.run {
        withContext(Dispatchers.IO) {
            var pendingConfig: InterfaceConfig? = null
            while (currentCoroutineContext().isActive) {
                val profile = store.activeProfile() ?: return@withContext false
                SystemTelemetry.updateProfile(profile)
                val exitSelected = selectedExitNode.value.isNotEmpty()
                val effectiveConfig = pendingConfig ?: warmCache.seed(
                    profile,
                    underlay.lan,
                    acceptExternalRoutes.value,
                    acceptDns.value,
                    exitSelected = exitSelected,
                    exitAllowLan = exitAllowLan.value,
                )
                val installedRoutes = if (acceptExternalRoutes.value) effectiveConfig.externalRoutes else emptySet()
                val installedExitRoutes = exitIpv4Routes(
                    exitSelected,
                    exitAllowLan.value,
                    underlay.lan,
                    profile.config.hub.allowed + installedRoutes,
                )
                val installedDns = OsDnsConfig(
                    enabled = (acceptDns.value && effectiveConfig.osDns.enabled) || exitSelected,
                    searchDomain = if (acceptDns.value) effectiveConfig.osDns.searchDomain else null,
                )
                val initialTunConfig = TunRouteConfig(
                    externalRoutes = installedRoutes,
                    exitRoutes = installedExitRoutes,
                    ipv6Blackhole = exitSelected,
                    osDns = installedDns,
                )
                pendingConfig = try {
                    runSingleInterface(
                        underlay,
                        endpoints,
                        profile,
                        initialTunConfig,
                        if (acceptDns.value && effectiveConfig.osDns.enabled) effectiveConfig.cachedDns else DnsConfig(),
                        if (installedDns.enabled) effectiveConfig.cachedExternalCidrs else emptyList(),
                        effectiveConfig.cachedExitDns,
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
        tunConfig: TunRouteConfig,
    ): ParcelFileDescriptor {
        val cfg = profile.config
        val ip = cfg.address.ip
        val chosenMtu = tunnelMtu(underlay)
        DiagnosticsLog.i("Tunnel") {
            "establishing interface addr=${cfg.address} mtu=$chosenMtu(link=${underlay.links.mtu}) " +
                "transport=${underlay.transport} iface=${underlay.links.interfaceName} " +
                "hubRoutes=${cfg.hub.allowed.size} extRoutes=${tunConfig.externalRoutes.size} " +
                "exitRoutes=${tunConfig.exitRoutes.size} ipv6Blackhole=${tunConfig.ipv6Blackhole} " +
                "osDns=${tunConfig.osDns.enabled}(search=${tunConfig.osDns.searchDomain ?: "-"})"
        }
        val builder = service.Builder()
            .setSession("Warren")
            .setMtu(chosenMtu)
            .addAddress(ip.inet(), cfg.address.bits)
            .setConfigureIntent(pending)
            .setUnderlyingNetworks(arrayOf(underlay.network))
            .setMetered(false)
        if (tunConfig.ipv6Blackhole) {
            builder.addAddress(EXIT_IPV6_DUMMY_ADDRESS, 128)
            builder.addRoute("::", 0)
        } else {
            builder.allowFamily(OsConstants.AF_INET6)
        }
        (cfg.hub.allowed + tunConfig.externalRoutes + tunConfig.exitRoutes)
            .distinct()
            .forEach { builder.addRoute(it.network().inet(), it.bits) }
        if (tunConfig.osDns.enabled) {
            builder.addDnsServer(Ipv4.parse(cfg.control.host).inet())
            tunConfig.osDns.searchDomain?.let(builder::addSearchDomain)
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
        initialTunConfig: TunRouteConfig,
        initialDns: DnsConfig,
        initialExternalCidrs: List<Prefix>,
        initialExitDns: List<String>,
    ): InterfaceConfig? {
        var profile = initialProfile
        val ip = profile.config.address.ip
        var installed = profile.config
        val relaySession = java.util.UUID.randomUUID().toString().replace("-", "")
        val cm = runCatching { service.getSystemService(ConnectivityManager::class.java) }.getOrNull()
        val previousVpn = currentVpnNetwork(cm)
        val fd = establishInterface(underlay, profile, initialTunConfig).detachFd()
        DiagnosticsLog.syncNative()
        check(WireGuard.open(fd, ip.bits, Ipv4.parse(installed.control.host).bits, installed.control.port))
        val nativeInteractive = NativeInteractiveController(WireGuard::setInteractive)
        nativeInteractive.apply(isInteractive.value)
        DiagnosticsLog.i("Tunnel") { "native engine opened fd=$fd local=$ip control=${installed.control}" }
        var rebuildConfig: InterfaceConfig? = null
        var reachedConnected = false
        var currentTunConfig = initialTunConfig
        var interfaceChangeNanos = SystemClock.elapsedRealtimeNanos()
        try {
            bindSockets(underlay)
            val nativeControl = NativeExitDnsController(WireGuard::setDns, WireGuard::setExit)
            fun buildDnsWire(
                cfg: AgentConfig?,
                acceptPrivateDns: Boolean = acceptDns.value,
                servers: List<InetAddress> = underlayDns.value,
                osDnsEnabled: Boolean = currentTunConfig.osDns.enabled,
                exitMode: Boolean,
                exitAvailable: Boolean,
            ): String = cfg?.nativeDnsConfig(
                acceptDns = acceptPrivateDns,
                underlayDns = servers,
                underlayInterfaceName = underlay.links.interfaceName,
                exitMode = exitMode,
                exitAvailable = exitAvailable,
            ) ?: nativeDnsConfig(
                virtualIp = installed.control.host,
                hubAllowed = installed.hub.allowed,
                dns = initialDns,
                enabled = osDnsEnabled && acceptPrivateDns && initialDns.hasContent,
                underlayDns = servers,
                externalCidrs = initialExternalCidrs,
                underlayInterfaceName = underlay.links.interfaceName,
                exitMode = exitMode,
                exitAvailable = false,
                exitDns = initialExitDns,
            )
            val initialExitSelected = currentTunConfig.ipv6Blackhole
            nativeControl.applyDns(
                buildDnsWire(
                    cfg = null,
                    exitMode = initialExitSelected,
                    exitAvailable = false,
                ),
            )
            nativeControl.applyExit("", initialExitSelected)
            var hubSpec = hubPeerSpec(
                profile,
                endpoints.select(profile.config.hub.endpoint),
                underlay.transport,
                isInteractive.value,
            )
            installHub(hubSpec, replacePeers = true, endpoints = endpoints)
            val port = WireGuard.lanPort().also { check(it in 1..65535) }
            DiagnosticsLog.i("Tunnel") { "lan listen_port=$port" }
            val emptyLan = "private_key=${profile.privateKey}\nreplace_peers=true\n"
            fun clearLan() = check(WireGuard.setLan(emptyLan, "", 0, ""))
            fun applyLan(cfg: AgentConfig, peers: List<Peer>, activeSubnets: Set<Prefix>, exitGatewayIp: String?, deadline: Long) {
                val relay = cfg.relay
                val relayConfig = relay?.let { r ->
                    val server = endpoints.select(cfg.hub.endpoint).copy(port = r.port)
                    relayPeerSpec(r, server, underlay.lan)
                }.orEmpty()
                val addresses = (peers.map { it.allowed.single().ip } + relay?.peers.orEmpty().map { it.address }).joinToString("\n")
                check(WireGuard.setLan(directUapi(emptyLan, peers, relay, activeSubnets, exitGatewayIp), addresses, deadline, relayConfig))
            }
            fun scheduleRebuild(tunConfig: TunRouteConfig, cfg: AgentConfig? = null) {
                clearLan()
                rebuildConfig = InterfaceConfig(
                    externalRoutes = tunConfig.externalRoutes,
                    osDns = tunConfig.osDns,
                    cachedDns = cfg?.dns ?: initialDns,
                    cachedExternalCidrs = cfg?.relay?.routes?.map { it.cidr } ?: initialExternalCidrs,
                    exitRoutes = tunConfig.exitRoutes,
                    ipv6Blackhole = tunConfig.ipv6Blackhole,
                    cachedExitDns = cfg?.exitDns ?: initialExitDns,
                )
            }
            fun swapInterface(nextTunConfig: TunRouteConfig, cfg: AgentConfig?, exitSelected: Boolean, exitAvailable: Boolean): Boolean {
                nativeControl.applyDns(
                    buildDnsWire(
                        cfg = cfg,
                        osDnsEnabled = nextTunConfig.osDns.enabled,
                        exitMode = exitSelected,
                        exitAvailable = exitAvailable,
                    ),
                )
                val newFd = establishInterface(underlay, profile, nextTunConfig).detachFd()
                if (!WireGuard.swapTun(newFd)) {
                    DiagnosticsLog.w("Tunnel") { "seamless TUN swap failed; falling back to full rebuild" }
                    return false
                }
                currentTunConfig = nextTunConfig
                interfaceChangeNanos = SystemClock.elapsedRealtimeNanos()
                DiagnosticsLog.i("Tunnel") {
                    "swapped interface seamlessly fd=$newFd extRoutes=${nextTunConfig.externalRoutes.size} " +
                        "exitRoutes=${nextTunConfig.exitRoutes.size} ipv6Blackhole=${nextTunConfig.ipv6Blackhole} " +
                        "osDns=${nextTunConfig.osDns.enabled}(search=${nextTunConfig.osDns.searchDomain ?: "-"})"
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
                    underlayLan = underlay.lan,
                    observePaths = observePaths,
                ) {
                    var latestConfig: AgentConfig? = null
                    var latestPeers: List<Peer> = emptyList()
                    var latestResolved: List<ResolvedExternalRoute> = emptyList()
                    var latestDns: DnsSnapshot? = null
                    var latestExitState: ExitNodeState = ExitNodeState.Off
                    var lanDeadline = 0L
                    fun resetToRecovering(failed: Boolean = false) {
                        lanDeadline = 0L
                        clear()
                        val exitSelected = selectedExitNode.value.isNotEmpty()
                        nativeControl.resetToRecovering(
                            exitSelected = exitSelected,
                            recoveringDnsWire = {
                                buildDnsWire(
                                    cfg = latestConfig,
                                    exitMode = true,
                                    exitAvailable = false,
                                )
                            },
                            clearLan = ::clearLan,
                        )
                        publish(VpnStatus(Phase.RECOVERING, failed = failed))
                    }
                    coroutineScope {
                        val pollJob = launch {
                            var first = true
                            var failures = 0
                            var transientSetupRetries = 0
                            while (currentCoroutineContext().isActive) {
                                val requestPoll = selectPeerPoll(profile.config, underlay.lan)
                                val before = SystemClock.elapsedRealtime()
                                val requestNanos = SystemClock.elapsedRealtimeNanos()
                                val wait = if (first || failures > 0) 0 else requestPoll.waitWithinLease(requestNanos, lanDeadline)
                                val readMargin = if (wait == 0) 10 else requestPoll.readMarginSecs
                                val (updated, nextDeadline) = try {
                                    val reply = AgentClient.poll(profile.config, wait, underlay.lan, port,
                                        relaySession, readMarginSecs = readMargin, onForbidden = {
                                            warmCache.clear()
                                            revoke()
                                        })
                                    val elapsedMs = SystemClock.elapsedRealtime() - before
                                    val nowNanos = SystemClock.elapsedRealtimeNanos()
                                    val renewed = requestPoll.renewedDeadline(requestNanos, nowNanos)
                                        ?: run { lanDeadline = 0L; throw IOException("Control reply exceeded lease") }
                                    val nextPoll = selectPeerPoll(reply ?: profile.config, underlay.lan)
                                    val effectiveDeadline = nextPoll.capDeadline(renewed, nowNanos)
                                    DiagnosticsLog.d("Tunnel") {
                                        "poll ok poll=${if (requestPoll == nextPoll) "$nextPoll" else "$requestPoll->$nextPoll"} " +
                                            "updated=${updatedLabel(reply)} wait=$wait elapsedMs=$elapsedMs " +
                                            "leaseMs=${(effectiveDeadline - nowNanos) / 1_000_000L}"
                                    }
                                    reply to effectiveDeadline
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
                                            val nextSpec = hubPeerSpec(
                                                profile,
                                                endpoints.select(profile.config.hub.endpoint),
                                                underlay.transport,
                                                isInteractive.value,
                                            )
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
                                val exitState = resolveExitNode(selectedExitNode.value, profile.config.exitNodes)
                                val nativeExit = resolveNativeExitState(selectedExitNode.value, profile.config, hasLiveLanLease = true)
                                val nextTunConfig = profile.config.desiredTunConfig(
                                    acceptExternalRoutes.value,
                                    acceptDns.value,
                                    nativeExit.selected,
                                    exitAllowLan.value,
                                    underlay.lan,
                                    activeSubnets,
                                )
                                val baseChanged = updated != null && (updated.address != installed.address ||
                                    updated.hub.allowed != installed.hub.allowed || updated.control != installed.control)
                                if (baseChanged) {
                                    DiagnosticsLog.i("Tunnel") {
                                        "scheduling interface rebuild baseChanged=true tunChanged=${currentTunConfig != nextTunConfig}"
                                    }
                                    scheduleRebuild(nextTunConfig, profile.config)
                                    return@launch
                                }
                                val peers = profile.config.eligibleLan(underlay.lan)
                                nativeControl.applyExit(nativeExit.gatewayIp.orEmpty(), nativeExit.selected)
                                applyLan(profile.config, peers, activeSubnets, nativeExit.gatewayIp, lanDeadline)
                                nativeControl.applyDns(
                                    buildDnsWire(
                                        cfg = profile.config,
                                        exitMode = nativeExit.selected,
                                        exitAvailable = nativeExit.available,
                                    ),
                                )
                                if (currentTunConfig != nextTunConfig) {
                                    DiagnosticsLog.i("Tunnel") {
                                        "swapping interface in-place extRoutes=${nextTunConfig.externalRoutes.size} " +
                                            "exitRoutes=${nextTunConfig.exitRoutes.size} osDns=${nextTunConfig.osDns.enabled}"
                                    }
                                    if (!swapInterface(nextTunConfig, profile.config, nativeExit.selected, nativeExit.available)) {
                                        scheduleRebuild(nextTunConfig, profile.config)
                                        return@launch
                                    }
                                }
                                val dnsSnapshot = profile.config.resolveDns(acceptDns.value)
                                val stateChanged = resolvedExternalRoutes != latestResolved ||
                                    dnsSnapshot != latestDns ||
                                    exitState != latestExitState
                                latestConfig = profile.config
                                latestPeers = peers
                                latestResolved = resolvedExternalRoutes
                                latestDns = dnsSnapshot
                                latestExitState = exitState
                                if (updated != null) {
                                    val candidate = hubPeerSpec(
                                        profile,
                                        endpoints.select(profile.config.hub.endpoint),
                                        underlay.transport,
                                        isInteractive.value,
                                    )
                                    if (candidate != hubSpec) {
                                        val replace = candidate.needsPeerReplacement(hubSpec)
                                        installHub(candidate, replacePeers = replace, endpoints = endpoints)
                                        if (replace) first = true
                                        hubSpec = candidate
                                    }
                                    installed = updated
                                }
                                if (!ready || updated != null || stateChanged) {
                                    reachedConnected = true
                                    update(profile.config, peers, resolvedExternalRoutes, dnsSnapshot, exitState)
                                }
                                WireGuard.setForwarding(true)
                                val elapsed = SystemClock.elapsedRealtime() - before
                                if (elapsed < 1000) delay(1000 - elapsed)
                            }
                        }
                        val prefJob = launch {
                            combine(
                                acceptExternalRoutes,
                                acceptDns,
                                selectedExitNode,
                                exitAllowLan,
                                ::PrefSnapshot,
                            ).distinctUntilChanged().collect { prefs ->
                                val cfg = latestConfig
                                val exitSelected = prefs.selectedExitNode.isNotEmpty()
                                if (cfg == null) {
                                    val nextExt = if (prefs.acceptExternalRoutes) currentTunConfig.externalRoutes else emptySet()
                                    val nextExitRoutes = exitIpv4Routes(exitSelected, prefs.exitAllowLan, underlay.lan, installed.hub.allowed + nextExt)
                                    val nextOsDns = OsDnsConfig(
                                        enabled = (prefs.acceptDns && initialDns.hasContent) || exitSelected,
                                        searchDomain = if (prefs.acceptDns && initialDns.hasContent) initialDns.domain else null,
                                    )
                                    val nextTun = TunRouteConfig(nextExt, nextExitRoutes, exitSelected, nextOsDns)
                                    if (nextTun != currentTunConfig) {
                                        if (!swapInterface(nextTun, null, exitSelected, exitAvailable = false)) {
                                            scheduleRebuild(nextTun)
                                            pollJob.cancel()
                                            return@collect
                                        }
                                    } else {
                                        nativeControl.applyDns(
                                            buildDnsWire(
                                                cfg = null,
                                                acceptPrivateDns = prefs.acceptDns,
                                                osDnsEnabled = nextOsDns.enabled,
                                                exitMode = exitSelected,
                                                exitAvailable = false,
                                            ),
                                        )
                                    }
                                    nativeControl.applyExit("", exitSelected)
                                    return@collect
                                }
                                val resolved = cfg.resolveExternalRoutes(prefs.acceptExternalRoutes, underlay.lan)
                                val nextActive = resolved.activeSubnets()
                                val exitState = resolveExitNode(prefs.selectedExitNode, cfg.exitNodes)
                                val nativeExit = resolveNativeExitState(
                                    prefs.selectedExitNode,
                                    cfg,
                                    hasLiveLanLease = lanDeadline > 0L,
                                )
                                val nextTun = cfg.desiredTunConfig(
                                    prefs.acceptExternalRoutes,
                                    prefs.acceptDns,
                                    nativeExit.selected,
                                    prefs.exitAllowLan,
                                    underlay.lan,
                                    nextActive,
                                )
                                val dnsWire = buildDnsWire(
                                    cfg = cfg,
                                    acceptPrivateDns = prefs.acceptDns,
                                    exitMode = nativeExit.selected,
                                    exitAvailable = nativeExit.available,
                                )
                                val turningExitOff = !nativeExit.selected && currentTunConfig.ipv6Blackhole
                                if (turningExitOff) {
                                    if (currentTunConfig != nextTun) {
                                        if (!swapInterface(nextTun, cfg, exitSelected = false, exitAvailable = false)) {
                                            DiagnosticsLog.i("Tunnel") { "rebuilding interface after turning exit node off" }
                                            scheduleRebuild(nextTun, cfg)
                                            pollJob.cancel()
                                            return@collect
                                        }
                                    }
                                    nativeControl.applyExit("", false)
                                    if (lanDeadline > 0L) {
                                        applyLan(cfg, latestPeers, nextActive, null, lanDeadline)
                                    }
                                    nativeControl.applyDns(dnsWire)
                                } else {
                                    nativeControl.applyExit(nativeExit.gatewayIp.orEmpty(), nativeExit.selected)
                                    if (lanDeadline > 0L) {
                                        applyLan(cfg, latestPeers, nextActive, nativeExit.gatewayIp, lanDeadline)
                                    }
                                    nativeControl.applyDns(dnsWire)
                                    if (currentTunConfig != nextTun) {
                                        if (!swapInterface(nextTun, cfg, nativeExit.selected, nativeExit.available)) {
                                            DiagnosticsLog.i("Tunnel") { "rebuilding interface after preference update" }
                                            scheduleRebuild(nextTun, cfg)
                                            pollJob.cancel()
                                            return@collect
                                        }
                                    }
                                }
                                val dnsSnapshot = cfg.resolveDns(prefs.acceptDns)
                                val changed = resolved != latestResolved || dnsSnapshot != latestDns || exitState != latestExitState
                                latestResolved = resolved
                                latestDns = dnsSnapshot
                                latestExitState = exitState
                                if (changed && lanDeadline > 0L) {
                                    update(cfg, latestPeers, resolved, dnsSnapshot, exitState)
                                }
                            }
                        }
                        val underlayDnsJob = launch {
                            underlayDns.collect { servers ->
                                val cfg = latestConfig
                                val nativeExit = resolveNativeExitState(
                                    selectedExitNode.value,
                                    cfg,
                                    hasLiveLanLease = lanDeadline > 0L,
                                )
                                nativeControl.applyDns(
                                    buildDnsWire(
                                        cfg = cfg,
                                        servers = servers,
                                        exitMode = nativeExit.selected,
                                        exitAvailable = nativeExit.available,
                                    ),
                                )
                            }
                        }
                        val interactiveJob = launch {
                            isInteractive.collect { interactive ->
                                hubSpec = applyInteractiveUpdate(
                                    interactive = interactive,
                                    rebuilding = rebuildConfig != null,
                                    nativeInteractive = nativeInteractive,
                                    currentHub = hubSpec,
                                    profile = profile,
                                    transport = underlay.transport,
                                    installHub = { candidate ->
                                        installHub(candidate, replacePeers = false, endpoints = endpoints)
                                    },
                                )
                            }
                        }
                        pollJob.join()
                        prefJob.cancel()
                        underlayDnsJob.cancel()
                        interactiveJob.cancel()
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

internal fun selectRelayDirectEndpoint(direct: Endpoint?, underlayLan: List<Prefix>): Endpoint? {
    if (direct == null) return null
    val ipv4 = runCatching { Ipv4.parse(direct.host) }.getOrNull()
    return when {
        ipv4 != null && ipv4.isPrivate ->
            direct.takeIf { underlayLan.any { it.contains(ipv4) && it.ip != ipv4 } }
        isRoutableWanIp(direct.host) -> direct
        else -> null
    }
}

internal fun relayPeerSpec(relay: RelayConfig, server: Endpoint, underlayLan: List<Prefix>): String = buildString {
    appendLine("$server ${relay.secret}")
    relay.peers.forEach { p ->
        val direct = selectRelayDirectEndpoint(p.direct, underlayLan)
        appendLine("${p.address} ${direct ?: "-"} ${p.key}")
    }
}

internal fun directUapi(
    emptyLan: String,
    peers: List<Peer>,
    relay: RelayConfig?,
    activeSubnets: Set<Prefix>,
    exitGatewayIp: String? = null,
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
        if (exitGatewayIp != null && p.address.toString() == exitGatewayIp) {
            appendLine("allowed_ip=0.0.0.0/0")
        }
        appendLine("persistent_keepalive_interval=${p.keepalive}")
    }
}
