package org.slopworks.warren.vpn

import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.ExternalRoute
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.RoutePeer

internal data class PeerPath(
    val id: String,
    val address: String,
    val name: String?,
    val direct: Boolean,
    val wifi: Boolean,
    val encrypted: Boolean,
    val hostname: String? = null,
)

internal enum class ExternalRouteStatus {
    ACTIVE,
    OPTED_OUT,
    LOCAL_CONFLICT,
}

internal data class ResolvedExternalRoute(
    val route: ExternalRoute,
    val status: ExternalRouteStatus,
)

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

internal fun needsOsRouteRebuild(installedSubnets: Set<Prefix>, nextActiveSubnets: Set<Prefix>): Boolean =
    installedSubnets != nextActiveSubnets

internal class PeerRoutes(
    config: AgentConfig,
    eligibleLan: List<Peer>,
    directory: List<RoutePeer>? = config.routePeers,
    private val resolvedExternalRoutes: List<ResolvedExternalRoute> = emptyList(),
    val dns: DnsSnapshot? = null,
) {
    private val eligible = eligibleLan.mapTo(mutableSetOf()) { it.allowed.single().ip }
    private val encrypted = config.relay?.peers.orEmpty().mapTo(mutableSetOf()) { it.address }
    // Older servers only supply LAN candidates. Use the current eligible
    // candidates as a fallback and require live proof for them too.
    private val peers = directory ?: (eligibleLan.map { RoutePeer(it.key, it.allowed.single().ip, null) } +
        config.relay?.peers.orEmpty().map { RoutePeer(it.key, it.address, null) })
    private val peerNames = peers.associate { it.address to it.name }

    fun paths(proven: Set<String>, wifi: Boolean): List<PeerPath> = peers.map { peer ->
        val address = peer.address.toString()
        val direct = (peer.address in eligible || peer.address in encrypted) && address in proven
        PeerPath(
            id = peer.id,
            address = address,
            name = peer.name,
            direct = direct,
            wifi = direct && wifi,
            encrypted = peer.address in encrypted,
            hostname = dns?.hostnamesByIp?.get(address),
        )
    }

    fun externalPaths(proven: Set<String>, wifi: Boolean): List<ExternalRoutePath> = resolvedExternalRoutes.map { resolved ->
        val gw = resolved.route.gatewayIp
        val gwAddress = gw.toString()
        val direct = gw in encrypted && gwAddress in proven
        ExternalRoutePath(
            cidr = resolved.route.cidr.toString(),
            label = resolved.route.label,
            gatewayIp = gwAddress,
            gatewayName = peerNames[gw],
            direct = direct,
            wifi = direct && wifi,
            status = resolved.status,
        )
    }
}

// Config changes and proof ticks share the session's serial dispatcher.
internal class RoutePublication(
    private val wifi: Boolean,
    private val proven: () -> Set<String>,
    private val publish: (VpnStatus) -> Unit,
) {
    private var snapshot: PeerRoutes? = null
    val ready get() = snapshot != null

    fun clear() { snapshot = null }

    fun update(
        config: AgentConfig,
        peers: List<Peer>,
        directory: List<RoutePeer>?,
        externalRoutes: List<ResolvedExternalRoute> = emptyList(),
        dns: DnsSnapshot? = null,
    ) {
        if (config.legacyRoutesMayBeTruncated || (config.routePage != null && directory == null)) {
            clear()
            publish(VpnStatus(Phase.CONNECTED, dns = dns, routesLoading = config.routePage != null))
        } else {
            snapshot = PeerRoutes(config, peers, directory ?: config.routePeers, externalRoutes, dns)
            tick()
        }
    }

    fun tick() {
        snapshot?.let {
            val currentProven = proven()
            publish(VpnStatus(Phase.CONNECTED, it.paths(currentProven, wifi), it.externalPaths(currentProven, wifi), it.dns))
        }
    }
}
