package org.slopworks.warren.vpn

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import org.slopworks.warren.agent.AgentClient
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.RoutePeer
import org.slopworks.warren.diag.DiagnosticsLog
import java.io.IOException

private const val LIVE_ROUTES_TICK_MS = 1_000L

// Run on the session's serial dispatcher. A directory denial fails this scope
// so even a config poll suspended in I/O is cancelled before the tunnel retries.
internal suspend fun withLiveRoutes(
    wifi: Boolean,
    proven: () -> Set<String>,
    publish: (VpnStatus) -> Unit,
    disableForwarding: () -> Unit,
    underlayLan: List<Prefix>? = null,
    observePaths: Flow<Boolean> = flowOf(true),
    wait: suspend (Long) -> Unit = { delay(it) },
    poll: suspend LiveRoutes.() -> Unit,
) = coroutineScope {
    var lastProven: Set<String>? = null
    val trackedProven = {
        val current = proven()
        if (current != lastProven) {
            if (lastProven != null) {
                DiagnosticsLog.i("Routes") { "direct paths changed $lastProven -> $current" }
            } else if (current.isNotEmpty()) {
                DiagnosticsLog.i("Routes") { "direct paths initial=$current" }
            }
            lastProven = current
        }
        current
    }
    val publication = RoutePublication(wifi, trackedProven, publish, underlayLan)
    val routes = LiveRoutes(this, publication, publish, disableForwarding)
    val ticker = launch {
        observePaths.distinctUntilChanged().collectLatest { observing ->
            if (!observing) return@collectLatest
            while (true) {
                publication.tick()
                wait(LIVE_ROUTES_TICK_MS)
            }
        }
    }
    try {
        routes.poll()
    } finally {
        routes.clear()
        ticker.cancel()
    }
}

internal class LiveRoutes(
    private val scope: CoroutineScope,
    private val publication: RoutePublication,
    private val publish: (VpnStatus) -> Unit,
    private val disableForwarding: () -> Unit,
) {
    private data class Snapshot(
        val config: AgentConfig,
        val peers: List<Peer>,
        val externalRoutes: List<ResolvedExternalRoute>,
        val dns: DnsSnapshot?,
        val exitNodeState: ExitNodeState,
    )

    private var routesJob: Job? = null
    private var routeSource: Pair<String, Endpoint>? = null
    private var routePeers: List<RoutePeer>? = null
    private var latest: Snapshot? = null
    val ready get() = publication.ready

    fun clear() {
        routesJob?.cancel()
        routesJob = null
        discardRoutes()
    }

    fun revoke() {
        DiagnosticsLog.w("Routes") { "device revoked by control server; disabling forwarding" }
        // This also invalidates the native LAN lease. Do it before the scope
        // unwinds and joins its children, then let the denial propagate.
        disableForwarding()
        discardRoutes()
        publish(VpnStatus(Phase.RECOVERING, failed = true))
    }

    private fun discardRoutes() {
        routeSource = null
        routePeers = null
        latest = null
        publication.clear()
    }

    fun update(
        config: AgentConfig,
        peers: List<Peer>,
        externalRoutes: List<ResolvedExternalRoute> = emptyList(),
        dns: DnsSnapshot? = null,
        exitNodeState: ExitNodeState = ExitNodeState.Off,
    ) {
        val page = config.routePage
        val source = page?.let { it.revision to config.control }
        val changed = source != routeSource
        if (changed) {
            clear()
            routeSource = source
            if (page?.next == null) routePeers = page?.peers
        }
        latest = Snapshot(config, peers, externalRoutes, dns, exitNodeState)
        publication.update(config, peers, routePeers, externalRoutes, dns, exitNodeState)
        if (!changed || page?.next == null) return

        routesJob = scope.launch {
            while (true) {
                val result = try {
                    AgentClient.routePeers(config)
                } catch (e: IOException) {
                    ensureActive()
                    if (e is AgentException && e.failure == AgentFailure.REVOKED) {
                        revoke()
                        throw e
                    }
                    DiagnosticsLog.w("Routes", e) { "routePeers fetch failed; retrying" }
                    null
                }
                ensureActive()
                if (routeSource != source) return@launch
                if (result != null) {
                    routePeers = result
                    val current = checkNotNull(latest)
                    publication.update(current.config, current.peers, result, current.externalRoutes, current.dns, current.exitNodeState)
                    return@launch
                }
                delay(1000)
            }
        }
    }
}
