package org.slopworks.warren.vpn

import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.diag.DiagnosticsLog
import java.net.Inet6Address
import java.net.InetAddress
import java.net.UnknownHostException

// One retry sequence for the lifetime of a single underlay.
internal class HubEndpoints(private val resolve: (String) -> Array<InetAddress>) {
    private var target: Endpoint? = null
    private var remaining = emptyList<InetAddress>().iterator()
    private var selected: Endpoint? = null
    private var failedWithAlternative = false

    fun select(endpoint: Endpoint): Endpoint {
        if (target != endpoint) {
            target = endpoint
            remaining = emptyList<InetAddress>().iterator()
            selected = null
            failedWithAlternative = false
        }
        selected?.let { return it }
        if (!remaining.hasNext()) {
            val start = System.nanoTime()
            val resolved = try {
                resolve(endpoint.host).asSequence()
                    .filterNot { it.isAnyLocalAddress || it.isMulticastAddress }
                    .filterNot { it is Inet6Address && it.isLinkLocalAddress && it.scopeId == 0 }
                    .distinct()
                    .toList()
            } catch (e: Exception) {
                DiagnosticsLog.w("HubEndpoints", e) {
                    "resolve host=${endpoint.host} failed in ${(System.nanoTime() - start) / 1_000_000L}ms"
                }
                throw e
            }
            DiagnosticsLog.i("HubEndpoints") {
                "resolved host=${endpoint.host} -> ${resolved.map { it.hostAddress }} in ${(System.nanoTime() - start) / 1_000_000L}ms"
            }
            remaining = resolved.iterator()
        }
        if (!remaining.hasNext()) throw UnknownHostException(endpoint.host)
        failedWithAlternative = false
        return Endpoint(checkNotNull(remaining.next().hostAddress), endpoint.port).also {
            selected = it
            DiagnosticsLog.i("HubEndpoints") { "selected hub endpoint=$it (moreAlternatives=${remaining.hasNext()})" }
        }
    }

    fun hasAlternative(): Boolean = remaining.hasNext()

    fun consumeFailedAlternative(): Boolean {
        val result = failedWithAlternative
        failedWithAlternative = false
        return result
    }

    fun failed() {
        val prev = selected
        selected = null
        failedWithAlternative = remaining.hasNext()
        DiagnosticsLog.w("HubEndpoints") { "marked hub endpoint failed=$prev hasAlternative=$failedWithAlternative" }
    }
}
