package org.slopworks.warren.vpn

import androidx.compose.runtime.Immutable
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.ExitNode
import org.slopworks.warren.agent.ExternalRoute
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.RoutePeer

@Immutable
internal sealed interface ExitNodeState {
    data object Off : ExitNodeState
    data class Active(val node: ExitNode) : ExitNodeState
    data class Unavailable(val selectedIp: String) : ExitNodeState
}

internal fun resolveExitNode(
    selectedIp: String,
    availableExitNodes: List<ExitNode>,
): ExitNodeState {
    val trimmed = selectedIp.trim()
    if (trimmed.isEmpty()) return ExitNodeState.Off
    val match = availableExitNodes.firstOrNull { it.overlayIp == trimmed }
    return if (match != null) ExitNodeState.Active(match) else ExitNodeState.Unavailable(trimmed)
}

internal fun subtractCidrs(base: Prefix, excluded: List<Prefix>): List<Prefix> {
    var remaining = listOf(Prefix(base.network(), base.bits))
    for (rawEx in excluded) {
        val ex = Prefix(rawEx.network(), rawEx.bits)
        remaining = remaining.flatMap { subtractPrefix(it, ex) }
        if (remaining.isEmpty()) break
    }
    return remaining.sortedWith(compareBy<Prefix>({ it.ip.bits.toUInt() }, { it.bits }))
}

private fun subtractPrefix(target: Prefix, excluded: Prefix): List<Prefix> {
    if (!target.overlaps(excluded)) return listOf(target)
    if (excluded.bits <= target.bits) return emptyList()
    val result = mutableListOf<Prefix>()
    var currentNet = target.ip.bits
    for (b in target.bits until excluded.bits) {
        val splitBit = 1 shl (31 - b)
        val nextBits = b + 1
        val left = Prefix(Ipv4(currentNet), nextBits)
        val right = Prefix(Ipv4(currentNet or splitBit), nextBits)
        if (left.overlaps(excluded)) {
            result.add(right)
        } else {
            result.add(left)
            currentNet = currentNet or splitBit
        }
    }
    return result
}

internal fun exitIpv4Routes(
    exitSelected: Boolean,
    allowLan: Boolean,
    underlayLan: List<Prefix>,
    keepInVpn: List<Prefix>,
): List<Prefix> {
    if (!exitSelected) return emptyList()
    if (!allowLan || underlayLan.isEmpty()) return listOf(Prefix.IPV4_DEFAULT)
    val effectiveExcluded = underlayLan.flatMap { subtractCidrs(it, keepInVpn) }
    return subtractCidrs(Prefix.IPV4_DEFAULT, effectiveExcluded)
}

@Immutable
internal data class PeerPath(
    val id: String,
    val address: String,
    val name: String?,
    val direct: Boolean,
    val wifi: Boolean,
    val encrypted: Boolean,
    val hostname: String? = null,
)

internal enum class ExternalRouteStatus { ACTIVE, OPTED_OUT, LOCAL_CONFLICT }

internal data class ResolvedExternalRoute(val route: ExternalRoute, val status: ExternalRouteStatus)

@Immutable
internal data class ExternalRoutePath(
    val cidr: String,
    val label: String?,
    val gatewayIp: String,
    val gatewayName: String?,
    val direct: Boolean,
    val wifi: Boolean,
    val status: ExternalRouteStatus,
)

internal fun AgentConfig.eligibleLan(underlay: List<Prefix>): List<Peer> = lan.filter { peer ->
    val endpoint = Ipv4.parse(peer.endpoint.host)
    underlay.any { it.contains(endpoint) && it.ip != endpoint }
}

internal fun AgentConfig.resolveExternalRoutes(
    acceptExternalRoutes: Boolean,
    underlayLan: List<Prefix>,
): List<ResolvedExternalRoute> = relay?.routes.orEmpty().map { route ->
    val status = when {
        !acceptExternalRoutes -> ExternalRouteStatus.OPTED_OUT
        underlayLan.any { it.overlaps(route.cidr) } -> ExternalRouteStatus.LOCAL_CONFLICT
        else -> ExternalRouteStatus.ACTIVE
    }
    ResolvedExternalRoute(route, status)
}

internal fun List<ResolvedExternalRoute>.activeSubnets(): Set<Prefix> =
    filter { it.status == ExternalRouteStatus.ACTIVE }.mapTo(linkedSetOf()) { it.route.cidr }

internal class PeerRoutes(
    config: AgentConfig,
    eligibleLan: List<Peer>,
    directory: List<RoutePeer>? = config.routePeers,
    private val resolvedExternalRoutes: List<ResolvedExternalRoute> = emptyList(),
    val dns: DnsSnapshot? = null,
    val exitNodes: List<ExitNode> = config.exitNodes,
    val exitNodeState: ExitNodeState = ExitNodeState.Off,
    underlayLan: List<Prefix>? = null,
) {
    private val eligible = eligibleLan.mapTo(mutableSetOf()) { it.allowed.single().ip }
    private val encrypted = config.relay?.peers.orEmpty().mapTo(mutableSetOf()) { it.address }
    private val localLanDirect = buildSet {
        addAll(eligible)
        config.relay?.peers.orEmpty().forEach { peer ->
            val ip = peer.direct?.host?.let { runCatching { Ipv4.parse(it) }.getOrNull() }
            if (ip != null && ip.isPrivate && (underlayLan == null || underlayLan.any { it.contains(ip) && it.ip != ip })) {
                add(peer.address)
            }
        }
    }
    private val peers = directory ?: (eligibleLan.map { RoutePeer(it.key, it.allowed.single().ip, null) } +
        config.relay?.peers.orEmpty().map { RoutePeer(it.key, it.address, null) })
    private val peerNames = peers.associate { it.address to it.name }

    fun paths(proven: Set<String>, wifi: Boolean): List<PeerPath> = peers.map { peer ->
        val address = peer.address.toString()
        val direct = (peer.address in eligible || peer.address in encrypted) && address in proven
        PeerPath(
            peer.id,
            address,
            peer.name,
            direct,
            direct && wifi && peer.address in localLanDirect,
            peer.address in encrypted,
            dns?.hostnamesByIp?.get(address),
        )
    }

    fun externalPaths(proven: Set<String>, wifi: Boolean): List<ExternalRoutePath> = resolvedExternalRoutes.map { resolved ->
        val gw = resolved.route.gatewayIp
        val gwAddress = gw.toString()
        val direct = gw in encrypted && gwAddress in proven
        ExternalRoutePath(
            resolved.route.cidr.toString(),
            resolved.route.label,
            gwAddress,
            peerNames[gw],
            direct,
            direct && wifi && gw in localLanDirect,
            resolved.status,
        )
    }
}

// Config changes and proof ticks share the session's serial dispatcher.
internal class RoutePublication(
    private val wifi: Boolean,
    private val proven: () -> Set<String>,
    private val publish: (VpnStatus) -> Unit,
    private val underlayLan: List<Prefix>? = null,
) {
    private var snapshot: PeerRoutes? = null
    private var lastPublishedProven: Set<String>? = null
    val ready get() = snapshot != null

    fun clear() {
        snapshot = null
        lastPublishedProven = null
    }

    fun update(
        config: AgentConfig,
        peers: List<Peer>,
        directory: List<RoutePeer>?,
        externalRoutes: List<ResolvedExternalRoute> = emptyList(),
        dns: DnsSnapshot? = null,
        exitNodeState: ExitNodeState = ExitNodeState.Off,
    ) {
        if (config.legacyRoutesMayBeTruncated || (config.routePage != null && directory == null)) {
            clear()
            publish(
                VpnStatus(
                    Phase.CONNECTED,
                    dns = dns,
                    routesLoading = config.routePage != null,
                    exitNodes = config.exitNodes,
                    exitNodeState = exitNodeState,
                ),
            )
        } else {
            snapshot = PeerRoutes(
                config,
                peers,
                directory ?: config.routePeers,
                externalRoutes,
                dns,
                config.exitNodes,
                exitNodeState,
                underlayLan,
            )
            lastPublishedProven = null
            tick()
        }
    }

    fun tick() {
        val current = snapshot ?: return
        val currentProven = proven()
        if (currentProven == lastPublishedProven) return
        publish(
            VpnStatus(
                Phase.CONNECTED,
                current.paths(currentProven, wifi),
                current.externalPaths(currentProven, wifi),
                current.dns,
                exitNodes = current.exitNodes,
                exitNodeState = current.exitNodeState,
            ),
        )
        lastPublishedProven = currentProven.toSet()
    }
}
