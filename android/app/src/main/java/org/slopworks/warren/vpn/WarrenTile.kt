package org.slopworks.warren.vpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import org.slopworks.warren.MainActivity
import org.slopworks.warren.R
import org.slopworks.warren.agent.ProfileStore
import org.slopworks.warren.diag.DiagnosticsLog

internal enum class TileToggleAction { CONNECT, DISCONNECT }

private fun Phase.isActiveTile() = this != Phase.OFF && this != Phase.DISCONNECTING
internal fun tileStateFor(phase: Phase) = if (phase.isActiveTile()) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
internal fun tileToggleActionFor(phase: Phase) = if (phase.isActiveTile()) TileToggleAction.DISCONNECT else TileToggleAction.CONNECT

internal class WarrenTile : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val listener = TilePhaseListener(scope, WarrenVpnService.status, ::render)

    override fun onTileAdded() = render(WarrenVpnService.status.value.phase)
    override fun onStartListening() { listener.stop(); listener.start() }
    override fun onStopListening() = listener.stop()
    override fun onDestroy() { listener.stop(); scope.cancel(); super.onDestroy() }
    override fun onClick() { if (isLocked) unlockAndRun(::toggle) else toggle() }

    private fun toggle() {
        DiagnosticsLog.init(this)
        val phase = WarrenVpnService.status.value.phase
        val action = tileToggleActionFor(phase)
        DiagnosticsLog.i("Tile") { "clicked phase=$phase action=$action" }
        when (action) {
            TileToggleAction.DISCONNECT -> {
                WarrenVpnService.disconnect(this)
                render(WarrenVpnService.status.value.phase)
            }
            TileToggleAction.CONNECT -> {
                if (ProfileStore(this).canConnectFast() && VpnService.prepare(this) == null &&
                    runCatching { WarrenVpnService.connect(this) }.isSuccess
                ) render(WarrenVpnService.status.value.phase)
                else launchApp()
            }
        }
    }

    private fun render(phase: Phase) {
        qsTile?.apply {
            state = tileStateFor(phase)
            subtitle = getString(when (phase) {
                Phase.OFF -> R.string.status_off
                Phase.CONNECTING -> R.string.status_connecting
                Phase.CONNECTED -> R.string.status_connected
                Phase.RECOVERING -> R.string.status_recovering
                Phase.DISCONNECTING -> R.string.status_disconnecting
            })
            updateTile()
        }
    }

    // The Intent overload runs only on Android 12 and 13.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun launchApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else startActivityAndCollapse(intent)
    }

    companion object {
        fun requestUpdate(context: Context) {
            val app = context.applicationContext
            runCatching { requestListeningState(app, ComponentName(app, WarrenTile::class.java)) }
        }
    }
}

internal class TilePhaseListener(
    private val scope: CoroutineScope,
    private val status: StateFlow<VpnStatus>,
    private val render: (Phase) -> Unit,
) {
    private var collection: Job? = null

    fun start() {
        if (collection?.isActive == true) return
        collection = scope.launch { status.map { it.phase }.distinctUntilChanged().collect(render) }
    }

    fun stop() {
        collection?.cancel()
        collection = null
    }
}
