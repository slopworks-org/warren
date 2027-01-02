package org.slopworks.warren.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.slopworks.warren.MainActivity
import org.slopworks.warren.R
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.PendingEnrollment
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import org.slopworks.warren.diag.DiagnosticsLog
import java.net.InetAddress

internal class HealthySessionTracker(private val thresholdNanos: Long) {
    private val lock = Any()
    private var connectedSinceNanos = 0L
    private var achievedHealthyRun = false

    fun resetAttempt() = synchronized(lock) {
        connectedSinceNanos = 0L
        achievedHealthyRun = false
    }

    fun onPhase(phase: Phase, nowNanos: Long) = synchronized(lock) {
        if (phase == Phase.CONNECTED) {
            if (connectedSinceNanos == 0L) connectedSinceNanos = nowNanos
        } else {
            if (connectedSinceNanos != 0L && nowNanos - connectedSinceNanos >= thresholdNanos) {
                achievedHealthyRun = true
            }
            connectedSinceNanos = 0L
        }
    }

    fun wasHealthy(nowNanos: Long): Boolean = synchronized(lock) {
        achievedHealthyRun || (connectedSinceNanos != 0L && nowNanos - connectedSinceNanos >= thresholdNanos)
    }
}

internal class TunnelControlState(
    private val mutableStatus: MutableStateFlow<VpnStatus> = MutableStateFlow(VpnStatus(Phase.OFF)),
    private val onPhaseChange: () -> Unit = {},
) {
    private val lock = Any()
    var generation: Int = 0
        private set
    @Volatile var desired: Boolean? = null
        private set

    val status: StateFlow<VpnStatus> = mutableStatus.asStateFlow()
    val hasObservers: Flow<Boolean> = mutableStatus.subscriptionCount
        .map { it > 0 }
        .distinctUntilChanged()

    fun beginConnect(): Int = mutate {
        desired = true
        ++generation to setStatusLocked(VpnStatus(Phase.CONNECTING))
    }

    fun currentConnectGeneration(): Int? = synchronized(lock) { if (desired == true) generation else null }

    fun failConnectStart(expectedGeneration: Int): Boolean = synchronized(lock) {
        if (generation != expectedGeneration) return false
        desired = false
        true
    }

    fun beginDisconnect(): Int = synchronized(lock) { desired = false; ++generation }
    fun beginDisconnectIfCurrent(expectedGeneration: Int): Int? = synchronized(lock) {
        if (generation != expectedGeneration) return null
        desired = false
        ++generation
    }
    fun beginRestore(): Int? = synchronized(lock) { if (desired != null) null else ++generation }
    fun pauseForReplacement(): Int = synchronized(lock) { desired = false; ++generation }
    fun isCurrentDesired(expectedGeneration: Int): Boolean = synchronized(lock) { generation == expectedGeneration && desired == true }
    fun canContinueRestore(expectedGeneration: Int): Boolean = synchronized(lock) { generation == expectedGeneration && desired != false }

    fun onServiceDestroyed(ownedGeneration: Int) {
        mutate {
            if (desired == true && generation != ownedGeneration) return@mutate Unit to false
            generation++
            Unit to (mutableStatus.value.phase != Phase.OFF && setStatusLocked(VpnStatus(Phase.OFF)))
        }
    }

    fun finishDisallowed(expectedGeneration: Int, clearDesired: Boolean, failed: Boolean = false): Boolean = mutate {
        if (generation != expectedGeneration) return@mutate false to false
        if (clearDesired) desired = false
        true to setStatusLocked(VpnStatus(Phase.OFF, failed = failed))
    }

    fun markRestoreDesired(expectedGeneration: Int): Boolean = mutate {
        if (generation != expectedGeneration || desired == false) return@mutate false to false
        desired = true
        true to setStatusLocked(VpnStatus(Phase.CONNECTING))
    }

    fun publish(next: VpnStatus) {
        mutate { Unit to setStatusLocked(next) }
    }

    fun publishIfCurrent(expectedGeneration: Int, next: VpnStatus) {
        mutate { Unit to (generation == expectedGeneration && setStatusLocked(next)) }
    }

    fun finishStopIfCurrent(expectedGeneration: Int, failed: Boolean): Boolean = mutate {
        if (generation != expectedGeneration) return@mutate false to false
        true to setStatusLocked(VpnStatus(Phase.OFF, failed = failed))
    }

    private inline fun <T> mutate(block: () -> Pair<T, Boolean>): T {
        val (result, changed) = synchronized(lock, block)
        if (changed) onPhaseChange()
        return result
    }

    private fun setStatusLocked(next: VpnStatus): Boolean {
        val previous = mutableStatus.value
        mutableStatus.value = next
        if (previous.phase != next.phase || previous.failed != next.failed) {
            DiagnosticsLog.i("VpnState") {
                "phase ${previous.phase}(failed=${previous.failed}) -> ${next.phase}(failed=${next.failed}) " +
                    "gen=$generation desired=$desired peers=${next.peers?.size ?: -1}"
            }
        }
        return previous.phase != next.phase
    }
}

internal suspend fun <N : Any> runUnderlayTunnel(
    underlays: Flow<UnderlaySnapshot<N>?>,
    desired: () -> Boolean,
    healthy: HealthySessionTracker,
    nowNanos: () -> Long,
    createEndpoints: (UnderlaySnapshot<N>) -> HubEndpoints,
    runSession: suspend (UnderlaySnapshot<N>, HubEndpoints) -> Boolean,
    onStatus: (VpnStatus) -> Unit,
    onNoActiveProfile: () -> Unit,
    canRetry: () -> Boolean,
    wait: suspend (Long) -> Unit,
) {
    var attempted = false
    underlays.collectLatest { network ->
        if (network == null) {
            DiagnosticsLog.w("VpnService") { "underlay lost (attempted=$attempted)" }
            if (attempted) onStatus(VpnStatus(Phase.RECOVERING))
            return@collectLatest
        }
        if (network.suspended) {
            DiagnosticsLog.w("VpnService") {
                "underlay suspended net=${network.network} transport=${network.transport} (attempted=$attempted)"
            }
            if (attempted) onStatus(VpnStatus(Phase.RECOVERING))
            return@collectLatest
        }
        DiagnosticsLog.i("VpnService") {
            "underlay ready net=${network.network} transport=${network.transport} " +
                "iface=${network.links.interfaceName} mtu=${network.links.mtu} " +
                "lan=${network.lan} dns=${network.dnsServers.map { it.hostAddress }}"
        }
        val endpoints = createEndpoints(network)
        var lastRevoked = false
        retryTunnel(
            desired = desired,
            attempt = {
                healthy.resetAttempt()
                lastRevoked = false
                onStatus(VpnStatus(if (attempted) Phase.RECOVERING else Phase.CONNECTING))
                attempted = true
                try {
                    val active = runSession(network, endpoints)
                    if (!active) {
                        DiagnosticsLog.i("VpnService") { "no active profile; stopping tunnel" }
                        onNoActiveProfile()
                    }
                } catch (e: AgentException) {
                    if (e.failure == AgentFailure.REVOKED) lastRevoked = true
                    DiagnosticsLog.w("VpnService", e) { "session ended with AgentFailure.${e.failure}" }
                    throw e
                }
            },
            canRetry = canRetry,
            wait = {
                DiagnosticsLog.i("VpnService") { "waiting ${it}ms before tunnel retry" }
                onStatus(VpnStatus(Phase.RECOVERING, failed = true))
                wait(it)
            },
            hasAlternative = { !lastRevoked && endpoints.consumeFailedAlternative() },
            shouldResetBackoff = { !lastRevoked && healthy.wasHealthy(nowNanos()) },
        )
    }
}

internal const val DIAG_INTERACTIVE_TICK_MS = 1_000L
internal const val DIAG_INTERACTIVE_TELEMETRY_EVERY_TICKS = 5
internal const val DIAG_SCREEN_OFF_TICK_MS = 30_000L

internal suspend fun runDiagnosticsTicker(
    enabled: Flow<Boolean>,
    interactive: Flow<Boolean>,
    drainNativeLogs: () -> Unit,
    recordTelemetrySnapshot: () -> Unit,
    wait: suspend (Long) -> Unit = { delay(it) },
) {
    combine(
        enabled.distinctUntilChanged(),
        interactive.distinctUntilChanged(),
    ) { isEnabled, isInteractive ->
        if (isEnabled) isInteractive else null
    }.distinctUntilChanged().collectLatest { isInteractive ->
        if (isInteractive == null) return@collectLatest
        if (isInteractive) {
            var ticks = 0
            while (true) {
                wait(DIAG_INTERACTIVE_TICK_MS)
                ticks++
                if (ticks % DIAG_INTERACTIVE_TELEMETRY_EVERY_TICKS == 0) {
                    recordTelemetrySnapshot()
                } else {
                    drainNativeLogs()
                }
            }
        } else {
            while (true) {
                wait(DIAG_SCREEN_OFF_TICK_MS)
                recordTelemetrySnapshot()
            }
        }
    }
}

internal class WarrenVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private lateinit var store: ProfileStore
    private var running: Job? = null
    private var runningGeneration = 0
    private var ownedGeneration = 0

    override fun onCreate() {
        super.onCreate()
        appContext = applicationContext
        DiagnosticsLog.init(this)
        DiagnosticsLog.i("VpnService") { "onCreate" }
        store = ProfileStore(this)
        instance = this
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notification_channel_vpn), NotificationManager.IMPORTANCE_LOW),
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        DiagnosticsLog.i("VpnService") {
            "onStartCommand action=${intent?.action ?: "null(sticky)"} flags=$flags startId=$startId " +
                "desired=${control.desired} gen=${control.generation}"
        }
        if (intent?.action == ACTION_STOP) {
            stopByUser()
            return START_NOT_STICKY
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        startForeground(NOTIFICATION, notification(open))
        if (intent?.action == ACTION_CONNECT) {
            return control.currentConnectGeneration()?.let { startConnect(it, open) } ?: abortStart(startId)
        }

        // ACTION_RESTORE or null intent (Android START_STICKY restart).
        control.currentConnectGeneration()?.let { return startConnect(it, open) }
        if (running?.isActive == true && control.canContinueRestore(runningGeneration)) return START_STICKY
        val current = control.beginRestore() ?: return control.currentConnectGeneration()?.let { startConnect(it, open) } ?: abortStart(startId)
        ownedGeneration = current
        val previous = running
        previous?.cancel()
        runningGeneration = current
        running = scope.launch {
            previous?.join()
            val wants = withContext(persistence) { runCatching { store.wantsVpn }.getOrDefault(false) }
            if (!wants || !control.canContinueRestore(current) || VpnService.prepare(this@WarrenVpnService) != null) {
                disallowStart(current, clearDesired = false)
                return@launch
            }
            if (!control.markRestoreDesired(current)) return@launch
            runTunnel(current, open)
        }
        return START_STICKY
    }

    private fun startConnect(current: Int, open: PendingIntent): Int {
        ownedGeneration = current
        if (running?.isActive == true && runningGeneration == current) return START_STICKY
        val previous = running
        previous?.cancel()
        runningGeneration = current
        control.publishIfCurrent(current, VpnStatus(Phase.CONNECTING))
        running = scope.launch {
            previous?.join()
            if (!control.isCurrentDesired(current)) {
                disallowStart(current, clearDesired = true)
                return@launch
            }
            if (VpnService.prepare(this@WarrenVpnService) != null) {
                disallowStart(current, clearDesired = true, failed = true)
                return@launch
            }
            val enabled = withContext(persistence) { runCatching { store.enableVpnIfEnrolled() } }
            if (enabled.getOrNull() != true) {
                disallowStart(current, clearDesired = true, failed = enabled.isFailure)
                return@launch
            }
            if (!control.isCurrentDesired(current)) {
                disallowStart(current, clearDesired = true)
                return@launch
            }
            if (VpnService.prepare(this@WarrenVpnService) != null) {
                withContext(persistence) { runCatching { store.wantsVpn = false } }
                disallowStart(current, clearDesired = true, failed = true)
                return@launch
            }
            runTunnel(current, open)
        }
        return START_STICKY
    }

    private fun abortStart(startId: Int): Int {
        if (running?.isCompleted == false) return START_NOT_STICKY
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
        return START_NOT_STICKY
    }

    private fun disallowStart(current: Int, clearDesired: Boolean, failed: Boolean = false) {
        if (control.finishDisallowed(current, clearDesired, failed)) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private suspend fun runTunnel(current: Int, open: PendingIntent) {
        try {
            val powerManager = getSystemService(PowerManager::class.java)
            val isInteractive = MutableStateFlow(powerManager?.isInteractive ?: true)
            val screenReceiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    val interactive = when (intent.action) {
                        Intent.ACTION_SCREEN_ON -> true
                        Intent.ACTION_SCREEN_OFF -> false
                        else -> return
                    }
                    if (isInteractive.value != interactive) {
                        DiagnosticsLog.d("VpnService") { "screen interactive=$interactive" }
                        isInteractive.value = interactive
                    }
                }
            }
            val screenFilter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
            }
            ContextCompat.registerReceiver(
                this@WarrenVpnService,
                screenReceiver,
                screenFilter,
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            try {
                powerManager?.let { isInteractive.value = it.isInteractive }
                coroutineScope {
                    val diagJob = launch(Dispatchers.IO) {
                        runDiagnosticsTicker(
                            enabled = DiagnosticsLog.state.map { it.enabled },
                            interactive = isInteractive,
                            drainNativeLogs = DiagnosticsLog::drainNativeLogs,
                            recordTelemetrySnapshot = {
                                DiagnosticsLog.recordTelemetrySnapshot(this@WarrenVpnService, "periodic")
                            },
                        )
                    }
                    try {
                        val underlayDns = MutableStateFlow<List<InetAddress>>(emptyList())
                        val healthy = HealthySessionTracker(HEALTHY_SESSION_RESET_NANOS)
                        val publishStatus: (VpnStatus) -> Unit = { value ->
                            healthy.onPhase(value.phase, SystemClock.elapsedRealtimeNanos())
                            control.publishIfCurrent(current, value)
                        }
                        val session = TunnelSession(
                            this@WarrenVpnService, store, open,
                            ConnectionPrefs.acceptExternalRoutes.flow(this@WarrenVpnService),
                            ConnectionPrefs.acceptDns.flow(this@WarrenVpnService),
                            underlayDns,
                            ConnectionPrefs.selectedExitNode.flow(this@WarrenVpnService),
                            ConnectionPrefs.exitAllowLan.flow(this@WarrenVpnService),
                            observePaths = control.hasObservers,
                            isInteractive = isInteractive,
                            publish = publishStatus,
                        )
                        runUnderlayTunnel(
                            underlays = getSystemService(ConnectivityManager::class.java)
                                .underlays { underlayDns.value = it },
                            desired = { control.isCurrentDesired(current) },
                            healthy = healthy,
                            nowNanos = SystemClock::elapsedRealtimeNanos,
                            createEndpoints = { HubEndpoints(it.network::getAllByName) },
                            runSession = { network, endpoints -> session.run(network, endpoints) },
                            onStatus = publishStatus,
                            onNoActiveProfile = { disconnectIfCurrent(current, failed = false) },
                            canRetry = {
                                val consent = VpnService.prepare(this@WarrenVpnService) == null
                                if (!consent) {
                                    DiagnosticsLog.w("VpnService") { "retry aborted: VPN consent missing" }
                                    disconnectIfCurrent(current, failed = true)
                                }
                                consent
                            },
                            wait = { delay(it) },
                        )
                    } finally {
                        diagJob.cancel()
                    }
                }
            } finally {
                runCatching { unregisterReceiver(screenReceiver) }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            DiagnosticsLog.e("VpnService", e) { "runTunnel fatal error" }
            disconnectIfCurrent(current, failed = true)
        }
    }

    private fun notification(open: PendingIntent): Notification {
        val stop = PendingIntent.getService(this, 0, Intent(this, javaClass).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_warren_vpn)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_vpn))
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, getString(R.string.warren_ui_disconnect), stop).build())
            .setOngoing(true)
            .build()
    }

    private fun stopByUser(failed: Boolean = false) = disconnect(this, failed = failed)

    private fun disconnectIfCurrent(expectedGeneration: Int, failed: Boolean = false) {
        val next = control.beginDisconnectIfCurrent(expectedGeneration) ?: return
        val app = applicationContext
        appContext = app
        controlScope.launch(persistence) { runCatching { ProfileStore(app).wantsVpn = false } }
        stopTunnel(next, failed)
    }

    private fun stopTunnel(current: Int, failed: Boolean = false) {
        ownedGeneration = current
        val old = running
        if (old != null && !old.isCompleted) {
            control.publishIfCurrent(current, VpnStatus(Phase.DISCONNECTING))
            old.cancel()
            scope.launch {
                old.join()
                finishStop(current, failed)
            }
        } else {
            finishStop(current, failed)
        }
    }

    private fun finishStop(current: Int, failed: Boolean) {
        if (control.finishStopIfCurrent(current, failed)) {
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf() }
        }
    }

    override fun onRevoke() {
        DiagnosticsLog.w("VpnService") { "onRevoke called" }
        scope.launch { stopByUser(failed = true) }
    }

    override fun onDestroy() {
        if (DiagnosticsLog.isEnabled) {
            DiagnosticsLog.drainNativeLogs()
        }
        DiagnosticsLog.i("VpnService") { "onDestroy ownedGen=$ownedGeneration" }
        scope.cancel()
        if (instance === this) {
            instance = null
            control.onServiceDestroyed(ownedGeneration)
        }
        super.onDestroy()
    }

    companion object {
        private const val ACTION_CONNECT = "org.slopworks.warren.CONNECT_VPN"
        private const val ACTION_RESTORE = "org.slopworks.warren.RESTORE_VPN"
        private const val ACTION_STOP = "org.slopworks.warren.STOP_VPN"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 41
        private const val HEALTHY_SESSION_RESET_NANOS = 10_000_000_000L

        @OptIn(ExperimentalCoroutinesApi::class)
        private val persistence = Dispatchers.IO.limitedParallelism(1)
        private val controlScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

        private var instance: WarrenVpnService? = null
        private var appContext: Context? = null
        private val control = TunnelControlState { appContext?.let(WarrenTile::requestUpdate) }
        val status: StateFlow<VpnStatus> = control.status

        fun connect(context: Context) {
            check(VpnService.prepare(context) == null)
            appContext = context.applicationContext
            val current = control.beginConnect()
            try {
                context.startForegroundService(Intent(context, WarrenVpnService::class.java).setAction(ACTION_CONNECT))
            } catch (e: Exception) {
                if (control.failConnectStart(current)) {
                    instance?.stopTunnel(current, failed = false) ?: control.publishIfCurrent(current, VpnStatus(Phase.OFF))
                }
                throw e
            }
        }

        fun disconnect(context: Context, failed: Boolean = false) {
            val app = context.applicationContext
            appContext = app
            val current = control.beginDisconnect()
            controlScope.launch(persistence) { runCatching { ProfileStore(app).wantsVpn = false } }
            instance?.stopTunnel(current, failed) ?: control.publish(VpnStatus(Phase.OFF, failed = failed))
        }

        suspend fun replaceProfile(store: ProfileStore, pending: PendingEnrollment, profile: Profile) {
            TunnelSession.lifetime.replace(
                pause = {
                    TunnelSession.warmCache.clear()
                    control.pauseForReplacement()
                    withContext(persistence) { store.pauseForEnrollment(pending) }
                },
                stopService = {
                    val current = control.pauseForReplacement()
                    instance?.stopTunnel(current) ?: control.finishStopIfCurrent(current, failed = false)
                },
                commit = {
                    TunnelSession.warmCache.clear()
                    withContext(persistence) { store.completeEnrollment(pending, profile) }
                },
            )
        }

        fun restore(context: Context) {
            appContext = context.applicationContext
            if (control.desired == false) return
            if (ProfileStore(context).wantsVpn && VpnService.prepare(context) == null) {
                context.startForegroundService(Intent(context, WarrenVpnService::class.java).setAction(ACTION_RESTORE))
            }
        }
    }
}

internal class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            DiagnosticsLog.init(context)
            DiagnosticsLog.i("Boot") { "received action=${intent.action}" }
            runCatching { WarrenVpnService.restore(context) }
            WarrenTile.requestUpdate(context)
        }
    }
}
