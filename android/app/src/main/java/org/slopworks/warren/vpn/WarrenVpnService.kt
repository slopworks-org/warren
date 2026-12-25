package org.slopworks.warren.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.slopworks.warren.MainActivity
import org.slopworks.warren.R
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.PendingEnrollment
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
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
        achievedHealthyRun ||
            (connectedSinceNanos != 0L && nowNanos - connectedSinceNanos >= thresholdNanos)
    }
}

internal class TunnelControlState(
    private val mutableStatus: MutableStateFlow<VpnStatus> = MutableStateFlow(VpnStatus(Phase.OFF)),
) {
    private val lock = Any()
    var generation: Int = 0
        private set
    @Volatile var desired: Boolean? = null
        private set

    val status: StateFlow<VpnStatus> = mutableStatus.asStateFlow()

    fun beginConnect(onPhaseChange: () -> Unit): Int {
        val (current, changed) = synchronized(lock) {
            desired = true
            val gen = ++generation
            gen to setStatusLocked(VpnStatus(Phase.CONNECTING))
        }
        if (changed) onPhaseChange()
        return current
    }

    fun currentConnectGeneration(): Int? = synchronized(lock) {
        if (desired == true) generation else null
    }

    fun failConnectStart(expectedGeneration: Int): Boolean = synchronized(lock) {
        if (generation != expectedGeneration) return false
        desired = false
        true
    }

    fun beginDisconnect(): Int = synchronized(lock) {
        desired = false
        ++generation
    }

    fun beginRestore(): Int? = synchronized(lock) {
        if (desired != null) return null
        ++generation
    }

    fun pauseForReplacement(): Int = synchronized(lock) {
        desired = false
        ++generation
    }

    fun onServiceDestroyed(ownedGeneration: Int, onPhaseChange: () -> Unit) {
        val changed = synchronized(lock) {
            if (desired == true && generation != ownedGeneration) return
            generation++
            if (mutableStatus.value.phase == Phase.OFF) return
            setStatusLocked(VpnStatus(Phase.OFF))
        }
        if (changed) onPhaseChange()
    }

    fun isCurrentDesired(expectedGeneration: Int): Boolean =
        synchronized(lock) { generation == expectedGeneration && desired == true }

    fun canContinueRestore(expectedGeneration: Int): Boolean =
        synchronized(lock) { generation == expectedGeneration && desired != false }

    fun finishDisallowed(
        expectedGeneration: Int,
        clearDesired: Boolean,
        failed: Boolean = false,
        onPhaseChange: () -> Unit,
    ): Boolean {
        val (isCurrent, changed) = synchronized(lock) {
            if (generation != expectedGeneration) return false
            if (clearDesired) desired = false
            true to setStatusLocked(VpnStatus(Phase.OFF, failed = failed))
        }
        if (changed) onPhaseChange()
        return isCurrent
    }

    fun markRestoreDesired(expectedGeneration: Int, onPhaseChange: () -> Unit): Boolean {
        val (isCurrent, changed) = synchronized(lock) {
            if (generation != expectedGeneration || desired == false) return false
            desired = true
            true to setStatusLocked(VpnStatus(Phase.CONNECTING))
        }
        if (changed) onPhaseChange()
        return isCurrent
    }

    fun publish(next: VpnStatus, onPhaseChange: () -> Unit) {
        val changed = synchronized(lock) { setStatusLocked(next) }
        if (changed) onPhaseChange()
    }

    fun publishIfCurrent(expectedGeneration: Int, next: VpnStatus, onPhaseChange: () -> Unit) {
        val changed = synchronized(lock) {
            if (generation != expectedGeneration) return
            setStatusLocked(next)
        }
        if (changed) onPhaseChange()
    }

    fun finishStopIfCurrent(expectedGeneration: Int, failed: Boolean, onPhaseChange: () -> Unit): Boolean {
        val (isCurrent, changed) = synchronized(lock) {
            if (generation != expectedGeneration) return false
            true to setStatusLocked(VpnStatus(Phase.OFF, failed = failed))
        }
        if (changed) onPhaseChange()
        return isCurrent
    }

    private fun setStatusLocked(next: VpnStatus): Boolean {
        val previous = mutableStatus.value
        mutableStatus.value = next
        return previous.phase != next.phase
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
        store = ProfileStore(this)
        instance = this
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.notification_channel_vpn), NotificationManager.IMPORTANCE_LOW),
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopByUser()
            return START_NOT_STICKY
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        startForeground(NOTIFICATION, notification(open))
        if (intent?.action == ACTION_CONNECT) {
            val current = control.currentConnectGeneration()
                ?: return abortStart(startId)
            return startConnect(current, open)
        }

        // ACTION_RESTORE or null intent (Android START_STICKY restart).
        control.currentConnectGeneration()?.let { current ->
            return startConnect(current, open)
        }
        if (running?.isActive == true && control.canContinueRestore(runningGeneration)) {
            return START_STICKY
        }
        val current = control.beginRestore()
        if (current == null) {
            control.currentConnectGeneration()?.let { connectGen ->
                return startConnect(connectGen, open)
            }
            return abortStart(startId)
        }
        ownedGeneration = current
        running?.cancel()
        runningGeneration = current
        running = scope.launch {
            val wants = withContext(persistence) { runCatching { store.wantsVpn }.getOrDefault(false) }
            if (!wants || !control.canContinueRestore(current) || VpnService.prepare(this@WarrenVpnService) != null) {
                disallowStart(current, clearDesired = false)
                return@launch
            }
            if (!control.markRestoreDesired(current) { WarrenTile.requestUpdate(this@WarrenVpnService) }) {
                return@launch
            }
            runTunnel(current, open)
        }
        return START_STICKY
    }

    private fun startConnect(current: Int, open: PendingIntent): Int {
        ownedGeneration = current
        if (running?.isActive == true && runningGeneration == current) return START_STICKY
        running?.cancel()
        runningGeneration = current
        control.publishIfCurrent(current, VpnStatus(Phase.CONNECTING)) {
            WarrenTile.requestUpdate(this)
        }
        running = scope.launch {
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
        // Leave an active stopTunnel teardown to finish stopForeground and stopSelf.
        if (running?.isCompleted == false) return START_NOT_STICKY
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
        return START_NOT_STICKY
    }

    private fun disallowStart(current: Int, clearDesired: Boolean, failed: Boolean = false) {
        if (control.finishDisallowed(current, clearDesired, failed) { WarrenTile.requestUpdate(this) }) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private suspend fun runTunnel(current: Int, open: PendingIntent) {
        try {
            val underlayDns = MutableStateFlow<List<InetAddress>>(emptyList())
            val healthy = HealthySessionTracker(HEALTHY_SESSION_RESET_NANOS)
            val session = TunnelSession(
                this@WarrenVpnService,
                store,
                open,
                RoutePrefs.acceptExternalRoutes(this@WarrenVpnService),
                DnsPrefs.acceptDns(this@WarrenVpnService),
                underlayDns,
            ) { value ->
                healthy.onPhase(value.phase, SystemClock.elapsedRealtimeNanos())
                control.publishIfCurrent(current, value) { WarrenTile.requestUpdate(this@WarrenVpnService) }
            }
            var attempted = false
            getSystemService(ConnectivityManager::class.java)
                .underlays { underlayDns.value = it }
                .collectLatest { network ->
                if (network == null) {
                    if (attempted) {
                        control.publishIfCurrent(current, VpnStatus(Phase.RECOVERING)) {
                            WarrenTile.requestUpdate(this@WarrenVpnService)
                        }
                    }
                    return@collectLatest
                }
                val endpoints = HubEndpoints(network.network::getAllByName)
                var lastRevoked = false
                retryTunnel(
                    desired = { control.isCurrentDesired(current) },
                    attempt = {
                        healthy.resetAttempt()
                        lastRevoked = false
                        control.publishIfCurrent(
                            current,
                            VpnStatus(if (attempted) Phase.RECOVERING else Phase.CONNECTING),
                        ) { WarrenTile.requestUpdate(this@WarrenVpnService) }
                        attempted = true
                        try {
                            session.run(network, endpoints)
                        } catch (e: AgentException) {
                            if (e.failure == AgentFailure.REVOKED) lastRevoked = true
                            throw e
                        }
                    },
                    canRetry = {
                        val consent = VpnService.prepare(this@WarrenVpnService) == null
                        if (!consent) stopByUser(failed = true)
                        consent
                    },
                    wait = {
                        control.publishIfCurrent(current, VpnStatus(Phase.RECOVERING, failed = true)) {
                            WarrenTile.requestUpdate(this@WarrenVpnService)
                        }
                        delay(it)
                    },
                    hasAlternative = { !lastRevoked && endpoints.consumeFailedAlternative() },
                    shouldResetBackoff = {
                        !lastRevoked && healthy.wasHealthy(SystemClock.elapsedRealtimeNanos())
                    },
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            stopByUser(failed = true)
        }
    }

    private fun notification(open: PendingIntent): Notification {
        val stop = PendingIntent.getService(this, 0, Intent(this, javaClass).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_warren_vpn)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_vpn))
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, getString(R.string.notification_disconnect), stop).build())
            .setOngoing(true)
            .build()
    }

    private fun stopByUser(failed: Boolean = false) {
        disconnect(this, failed = failed)
    }

    private fun stopTunnel(current: Int, failed: Boolean = false) {
        ownedGeneration = current
        val old = running
        if (old != null && !old.isCompleted) {
            control.publishIfCurrent(current, VpnStatus(Phase.DISCONNECTING)) {
                WarrenTile.requestUpdate(this)
            }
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
        if (control.finishStopIfCurrent(current, failed) { WarrenTile.requestUpdate(this) }) {
            // Android may keep the service bound. The worker has already
            // stopped, regardless of how these lifecycle calls finish.
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            runCatching { stopSelf() }
        }
    }

    override fun onRevoke() {
        scope.launch { stopByUser(failed = true) }
    }

    override fun onDestroy() {
        scope.cancel()
        if (instance === this) {
            instance = null
            control.onServiceDestroyed(ownedGeneration) { WarrenTile.requestUpdate(this) }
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

        // Activity, tile and service lifecycle callbacks run on the same
        // main thread and the VPN service uses the default app process.
        private var instance: WarrenVpnService? = null
        private var appContext: Context? = null
        private val control = TunnelControlState()
        val status: StateFlow<VpnStatus> = control.status

        fun connect(context: Context) {
            check(VpnService.prepare(context) == null)
            val app = context.applicationContext
            appContext = app
            val current = control.beginConnect { WarrenTile.requestUpdate(app) }
            try {
                context.startForegroundService(
                    Intent(context, WarrenVpnService::class.java).setAction(ACTION_CONNECT),
                )
            } catch (e: Exception) {
                if (control.failConnectStart(current)) {
                    val activeService = instance
                    if (activeService != null) {
                        activeService.stopTunnel(current, failed = false)
                    } else {
                        control.publishIfCurrent(current, VpnStatus(Phase.OFF)) {
                            WarrenTile.requestUpdate(app)
                        }
                    }
                }
                throw e
            }
        }

        fun disconnect(context: Context, failed: Boolean = false) {
            val app = context.applicationContext
            appContext = app
            val current = control.beginDisconnect()
            controlScope.launch(persistence) {
                runCatching { ProfileStore(app).wantsVpn = false }
            }
            val activeService = instance
            if (activeService != null) {
                activeService.stopTunnel(current, failed)
            } else {
                control.publish(VpnStatus(Phase.OFF, failed = failed)) {
                    WarrenTile.requestUpdate(app)
                }
            }
        }

        suspend fun replaceProfile(store: ProfileStore, pending: PendingEnrollment, profile: Profile) {
            TunnelSession.lifetime.replace(
                pause = {
                    control.pauseForReplacement()
                    withContext(persistence) { store.pauseForEnrollment(pending) }
                },
                stopService = {
                    val current = control.pauseForReplacement()
                    val activeService = instance
                    if (activeService != null) {
                        activeService.stopTunnel(current)
                    } else {
                        control.finishStopIfCurrent(current, failed = false) {
                            appContext?.let(WarrenTile::requestUpdate)
                        }
                    }
                },
                commit = {
                    withContext(persistence) { store.completeEnrollment(pending, profile) }
                },
            )
        }

        fun restore(context: Context) {
            appContext = context.applicationContext
            if (control.desired == false) return
            if (ProfileStore(context).wantsVpn && VpnService.prepare(context) == null) {
                context.startForegroundService(
                    Intent(context, WarrenVpnService::class.java).setAction(ACTION_RESTORE),
                )
            }
        }
    }
}

internal class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            runCatching { WarrenVpnService.restore(context) }
            WarrenTile.requestUpdate(context)
        }
    }
}
