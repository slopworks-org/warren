package org.slopworks.warren.vpn

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.callbackFlow
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.diag.DiagnosticsLog
import org.slopworks.warren.diag.SystemTelemetry
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

internal enum class Transport { WIFI, ETHERNET, OTHER }

internal interface UnderlayRoute {
    val destination: InetAddress
    val prefixLength: Int
    val unicast: Boolean
}

private data class AndroidUnderlayRoute(val route: RouteInfo) : UnderlayRoute {
    override val destination get() = route.destination.address
    override val prefixLength get() = route.destination.prefixLength
    override val unicast get() = if (prefixLength == 0) route.isDefaultRoute
        else Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || route.type == RouteInfo.RTN_UNICAST
}

internal data class UnderlayLinks(
    val interfaceName: String?,
    val addresses: Set<Pair<InetAddress, Int>>,
    val routes: Set<UnderlayRoute>,
    val mtu: Int,
) {
    fun onlyAddsIpv6To(previous: UnderlayLinks): Boolean {
        if (interfaceName != previous.interfaceName || mtu != previous.mtu) return false
        if (!addresses.containsAll(previous.addresses) || !routes.containsAll(previous.routes)) return false
        if ((addresses - previous.addresses).any { it.first !is Inet6Address }) return false
        val addedRoutes = routes - previous.routes
        if (addedRoutes.any { it.destination !is Inet6Address || !it.unicast }) return false
        val hasIpv4Default = previous.addresses.any { it.first is Inet4Address } &&
            previous.routes.any { it.destination is Inet4Address && it.prefixLength == 0 && it.unicast }
        val hasIpv6Default = previous.addresses.any { it.first is Inet6Address && !it.first.isLinkLocalAddress } &&
            previous.routes.any { it.destination is Inet6Address && it.prefixLength == 0 && it.unicast }
        if (!hasIpv4Default && !hasIpv6Default) return false
        if (addedRoutes.isEmpty()) return true
        val addedDefaults = addedRoutes.count { it.prefixLength == 0 }
        if (addedDefaults > 1) return false
        if (addedDefaults == 1 && previous.routes.any { it.destination is Inet6Address && it.prefixLength == 0 }) {
            return false
        }
        return addedRoutes.filter { it.prefixLength != 0 }.all { route ->
            route.prefixLength >= 10 && !route.destination.isLinkLocalAddress
        }
    }
}

internal typealias Underlay = UnderlaySnapshot<Network>

internal fun sanitizeUnderlayDns(servers: List<InetAddress>): List<InetAddress> =
    servers.filterNot { it.isLoopbackAddress || it.isAnyLocalAddress }.distinct()

internal data class UnderlaySnapshot<N : Any>(
    val network: N,
    val transport: Transport,
    val links: UnderlayLinks,
    val dnsServers: List<InetAddress> = emptyList(),
    val suspended: Boolean = false,
) {
    val wifi get() = transport == Transport.WIFI
    val lan = if (transport != Transport.OTHER) links.addresses.mapNotNull { (address, bits) ->
        if (address !is Inet4Address || bits !in 8..30) return@mapNotNull null
        Ipv4.parse(address.hostAddress ?: return@mapNotNull null).takeIf { it.isPrivate }?.let { Prefix(it, bits) }
    }.sortedWith(compareBy({ it.ip.bits }, { it.bits })).take(8) else emptyList()

    fun sameTransportAs(other: UnderlaySnapshot<N>) =
        network == other.network && transport == other.transport && links == other.links && suspended == other.suspended
}

internal class UnderlayTracker<N : Any>(
    private val onDnsServers: (List<InetAddress>) -> Unit = {},
    private val publish: (UnderlaySnapshot<N>?) -> Unit,
) {
    private var network: N? = null
    private var transport: Transport? = null
    private var links: UnderlayLinks? = null
    private var dnsServers: List<InetAddress> = emptyList()
    private var suspended: Boolean = false
    private var observed: UnderlaySnapshot<N>? = null

    fun available(network: N) { if (this.network != network) reset(network) }
    fun lost(network: N) { if (this.network == network) reset(null) }

    fun capabilities(network: N, transport: Transport, suspended: Boolean = false) {
        if (this.network != network) return
        this.transport = transport
        this.suspended = suspended
        emitReady(network)
    }

    fun properties(network: N, links: UnderlayLinks, dnsServers: List<InetAddress> = emptyList()) {
        if (this.network != network) return
        this.links = links
        this.dnsServers = sanitizeUnderlayDns(dnsServers)
        emitReady(network)
    }

    private fun reset(next: N?) {
        network = next; transport = null; links = null; dnsServers = emptyList(); suspended = false
        emit(null)
    }

    private fun emitReady(network: N) {
        emit(UnderlaySnapshot(network, transport ?: return, links ?: return, dnsServers, suspended))
    }

    private fun emit(next: UnderlaySnapshot<N>?) {
        val previous = observed
        if (next == previous) return
        observed = next
        if (next != null && previous != null && previous.suspended && next.suspended) {
            DiagnosticsLog.d("Underlay") { "ignoring update while suspended on net=${next.network}" }
            return
        }
        onDnsServers(if (next != null && !next.suspended) next.dnsServers else emptyList())
        if (next != null && previous != null && !previous.suspended && !next.suspended) {
            if (previous.sameTransportAs(next)) {
                DiagnosticsLog.d("Underlay") { "dns-only update on net=${next.network} dns=${next.dnsServers.map { it.hostAddress }}" }
                return
            }
            if (next.transport == previous.transport && next.network == previous.network && next.links.onlyAddsIpv6To(previous.links)) {
                DiagnosticsLog.i("Underlay") { "suppressed tunnel restart for IPv6-only addition on net=${next.network}" }
                return
            }
        }
        if (next != null && next.suspended) {
            DiagnosticsLog.i("Underlay") { "underlay suspended on net=${next.network} transport=${next.transport}" }
        } else if (previous != null && previous.suspended && next != null && !next.suspended) {
            DiagnosticsLog.i("Underlay") { "underlay resumed on net=${next.network} transport=${next.transport}" }
        }
        publish(next)
    }
}

internal fun ConnectivityManager.underlays(onDnsServers: (List<InetAddress>) -> Unit = {}) = callbackFlow {
    val request = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()
    val tracker = UnderlayTracker<Network>(onDnsServers = onDnsServers) { trySend(it) }
    val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            DiagnosticsLog.i("Underlay") { "onAvailable net=$network" }
            tracker.available(network)
        }

        override fun onLost(network: Network) {
            DiagnosticsLog.i("Underlay") { "onLost net=$network" }
            tracker.lost(network)
        }

        override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
            DiagnosticsLog.w("Underlay") { "onBlockedStatusChanged net=$network blocked=$blocked" }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            DiagnosticsLog.d("Underlay") { "onCapabilitiesChanged net=$network ${SystemTelemetry.formatCapabilities(caps)}" }
            tracker.capabilities(
                network,
                when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Transport.WIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Transport.ETHERNET
                    else -> Transport.OTHER
                },
                suspended = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED),
            )
        }

        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            DiagnosticsLog.d("Underlay") { "onLinkPropertiesChanged net=$network ${SystemTelemetry.formatLinkProperties(lp)}" }
            tracker.properties(
                network,
                UnderlayLinks(lp.interfaceName, lp.linkAddresses.map { it.address to it.prefixLength }.toSet(),
                    lp.routes.map(::AndroidUnderlayRoute).toSet(), lp.mtu),
                lp.dnsServers,
            )
        }
    }
    registerBestMatchingNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
    awaitClose { unregisterNetworkCallback(callback) }
}.buffer(Channel.CONFLATED)
