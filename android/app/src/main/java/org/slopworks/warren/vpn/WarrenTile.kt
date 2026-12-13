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

internal enum class TileToggleAction {
    CONNECT,
    DISCONNECT,
}

internal fun tileStateFor(phase: Phase): Int = when (phase) {
    Phase.OFF, Phase.DISCONNECTING -> Tile.STATE_INACTIVE
    Phase.CONNECTING, Phase.CONNECTED, Phase.RECOVERING -> Tile.STATE_ACTIVE
}

internal fun tileToggleActionFor(phase: Phase): TileToggleAction = when (phase) {
    Phase.OFF, Phase.DISCONNECTING -> TileToggleAction.CONNECT
    Phase.CONNECTING, Phase.CONNECTED, Phase.RECOVERING -> TileToggleAction.DISCONNECT
}

internal class WarrenTile : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val listener = TilePhaseListener(scope, WarrenVpnService.status, ::render)

    override fun onTileAdded() {
        render(WarrenVpnService.status.value.phase)
    }

    override fun onStartListening() {
        listener.stop()
        listener.start()
    }

    override fun onStopListening() = listener.stop()

    override fun onDestroy() {
        listener.stop()
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        if (isLocked) unlockAndRun(::toggle) else toggle()
    }

    private fun toggle() {
        val phase = WarrenVpnService.status.value.phase
        when (tileToggleActionFor(phase)) {
            TileToggleAction.DISCONNECT -> {
                WarrenVpnService.disconnect(this)
                render(WarrenVpnService.status.value.phase)
            }
            TileToggleAction.CONNECT -> {
                if (ProfileStore(this).canConnectFast() && VpnService.prepare(this) == null) {
                    if (runCatching { WarrenVpnService.connect(this) }.isSuccess) {
                        render(WarrenVpnService.status.value.phase)
                    } else {
                        launchApp()
                    }
                } else {
                    launchApp()
                }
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
        } else {
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        fun requestUpdate(context: Context) {
            val appContext = context.applicationContext
            runCatching {
                requestListeningState(appContext, ComponentName(appContext, WarrenTile::class.java))
            }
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
