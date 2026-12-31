package org.slopworks.warren

import android.Manifest
import android.app.Activity
import android.app.Application
import android.app.StatusBarManager
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.SideEffect
import androidx.core.content.FileProvider
import androidx.core.net.toUri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.slopworks.warren.agent.AgentClient
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.Enrollment
import org.slopworks.warren.agent.PendingEnrollment
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.ProfileStore
import org.slopworks.warren.diag.DiagnosticsError
import org.slopworks.warren.diag.DiagnosticsLog
import org.slopworks.warren.diag.SystemTelemetry
import org.slopworks.warren.ui.WarrenAction
import org.slopworks.warren.ui.WarrenApp
import org.slopworks.warren.ui.WarrenDiagnostics
import org.slopworks.warren.ui.WarrenDiagnosticsAction
import org.slopworks.warren.ui.WarrenDiagnosticsError
import org.slopworks.warren.ui.WarrenError
import org.slopworks.warren.ui.WarrenRoutes
import org.slopworks.warren.ui.WarrenUiState
import org.slopworks.warren.ui.WarrenUpdateAction
import org.slopworks.warren.ui.WarrenUpdateError
import org.slopworks.warren.updates.UPDATE_NOTIFICATION_CHANNEL
import org.slopworks.warren.updates.UpdateController
import org.slopworks.warren.updates.UpdateWorker
import org.slopworks.warren.updates.appNotificationsEnabled
import org.slopworks.warren.updates.automaticChecks
import org.slopworks.warren.updates.cancelUpdateNotification
import org.slopworks.warren.updates.clearSkippedVersion
import org.slopworks.warren.updates.installedVersion
import org.slopworks.warren.updates.installedVersionCode
import org.slopworks.warren.updates.latestRelease
import org.slopworks.warren.updates.markPermissionAsked
import org.slopworks.warren.updates.permissionAsked
import org.slopworks.warren.updates.setAutomaticChecks
import org.slopworks.warren.updates.setUpdateChannel
import org.slopworks.warren.updates.updateChannel
import org.slopworks.warren.updates.updateNotificationsEnabled
import org.slopworks.warren.vpn.ConnectionPrefs
import org.slopworks.warren.vpn.ExitNodeState
import org.slopworks.warren.vpn.ExternalRouteStatus
import org.slopworks.warren.vpn.Phase
import org.slopworks.warren.vpn.VpnStatus
import org.slopworks.warren.vpn.WarrenTile
import org.slopworks.warren.vpn.WarrenVpnService

class MainActivity : ComponentActivity() {
    private val model: WarrenModel by viewModels()
    private var camera: CameraScan? = null
    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (model.screen.value.canReadCode) {
            model.update { copy(scanner = allowed, error = if (allowed) null else WarrenError.CAMERA_DENIED) }
        }
    }
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        model.updates.setNotificationsEnabled(updateNotificationsEnabled())
    }
    private val photo = registerForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        if (uri != null) model.enrollFromPhoto(uri)
    }
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) connect()
        else model.error(WarrenError.VPN_DENIED)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        DiagnosticsLog.init(this)
        enableEdgeToEdge()
        setContent {
            val screen = model.screen.collectAsStateWithLifecycle().value
            val vpn = WarrenVpnService.status.collectAsStateWithLifecycle().value
            val acceptExternalRoutes = ConnectionPrefs.acceptExternalRoutes.flow(this).collectAsStateWithLifecycle().value
            val acceptDns = ConnectionPrefs.acceptDns.flow(this).collectAsStateWithLifecycle().value
            val exitAllowLan = ConnectionPrefs.exitAllowLan.flow(this).collectAsStateWithLifecycle().value
            val updates = model.updates.state.collectAsStateWithLifecycle().value
            val diagState = DiagnosticsLog.state.collectAsStateWithLifecycle().value
            SideEffect {
                // The live preview can show a still-valid enrollment token.
                if (screen.scanner) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            WarrenApp(
                state = screen.ui(vpn, acceptExternalRoutes, acceptDns, exitAllowLan),
                onAction = ::onAction,
                updates = updates,
                onUpdateAction = ::onUpdateAction,
                diagnostics = WarrenDiagnostics(
                    enabled = diagState.enabled,
                    logBytes = diagState.logBytes,
                    busy = diagState.busy,
                    error = when (diagState.error) {
                        DiagnosticsError.EXPORT_FAILED -> WarrenDiagnosticsError.EXPORT_FAILED
                        DiagnosticsError.NO_SHARE_APP -> WarrenDiagnosticsError.NO_SHARE_APP
                        null -> null
                    },
                ),
                onDiagnosticsAction = ::onDiagnosticsAction,
                cameraPreview = {
                    if (screen.scanner) {
                        ScanPreview(
                            canScan = !screen.busy && screen.error != WarrenError.CAMERA_UNAVAILABLE,
                            onCamera = { camera = it },
                            onTorch = { value -> model.update { copy(torch = value) } },
                            onCode = model::enrollFromCamera,
                            onUnavailable = { model.error(WarrenError.CAMERA_UNAVAILABLE) },
                        )
                    }
                },
            )
        }
    }

    override fun onResume() {
        super.onResume()
        model.updates.setNotificationsEnabled(updateNotificationsEnabled())
        DiagnosticsLog.refreshSize()
    }

    private fun onAction(action: WarrenAction) {
        when (action) {
            WarrenAction.CONNECT -> {
                if (!model.screen.value.canConnect) return
                DiagnosticsLog.i("UI") { "user tapped Connect" }
                model.error(null)
                val request = VpnService.prepare(this)
                if (request == null) connect() else vpnConsent.launch(request)
            }
            WarrenAction.DISCONNECT -> {
                DiagnosticsLog.i("UI") { "user tapped Disconnect" }
                model.error(null)
                if (runCatching { WarrenVpnService.disconnect(this) }.isFailure) model.error(WarrenError.VPN_FAILED)
            }
            WarrenAction.SCAN_QR -> {
                if (!model.screen.value.canReadCode) return
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    model.update { copy(scanner = true, torch = null, error = null) }
                } else permission.launch(Manifest.permission.CAMERA)
            }
            WarrenAction.CHOOSE_PHOTO -> {
                if (!model.screen.value.canReadCode) return
                model.error(null)
                photo.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
            }
            WarrenAction.CLOSE_SCANNER -> model.update { copy(scanner = false, error = null, torch = null) }
            WarrenAction.TOGGLE_TORCH -> camera?.toggleTorch()
            WarrenAction.ADD_TILE -> addTile()
            WarrenAction.REPLACE_PROFILE -> model.replaceProfile()
            WarrenAction.RETRY_ENROLLMENT -> model.retryEnrollment()
            WarrenAction.CANCEL_ENROLLMENT -> model.cancelEnrollment()
            WarrenAction.ENABLE_EXTERNAL_ROUTES -> ConnectionPrefs.acceptExternalRoutes.set(this, true)
            WarrenAction.DISABLE_EXTERNAL_ROUTES -> ConnectionPrefs.acceptExternalRoutes.set(this, false)
            WarrenAction.ENABLE_DNS -> ConnectionPrefs.acceptDns.set(this, true)
            WarrenAction.DISABLE_DNS -> ConnectionPrefs.acceptDns.set(this, false)
            is WarrenAction.SelectExitNode -> ConnectionPrefs.selectedExitNode.set(this, action.ip.orEmpty())
            is WarrenAction.SetExitAllowLan -> ConnectionPrefs.exitAllowLan.set(this, action.allow)
        }
    }

    private fun onDiagnosticsAction(action: WarrenDiagnosticsAction) {
        when (action) {
            is WarrenDiagnosticsAction.SetEnabled -> DiagnosticsLog.setEnabled(this, action.enabled)
            WarrenDiagnosticsAction.Clear -> model.clearDiagnostics()
            WarrenDiagnosticsAction.Share -> shareDiagnostics()
        }
    }

    private fun shareDiagnostics() {
        lifecycleScope.launch {
            val file = DiagnosticsLog.exportReport(this@MainActivity) ?: return@launch
            val uri = runCatching {
                FileProvider.getUriForFile(this@MainActivity, "$packageName.diagnostics", file)
            }.getOrElse {
                DiagnosticsLog.setError(DiagnosticsError.EXPORT_FAILED)
                return@launch
            }
            val share = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, file.name)
                clipData = ClipData.newUri(contentResolver, file.name, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            val chooser = Intent.createChooser(share, getString(R.string.warren_ui_diagnostics_share)).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            try {
                startActivity(chooser)
            } catch (_: ActivityNotFoundException) {
                DiagnosticsLog.setError(DiagnosticsError.NO_SHARE_APP)
            }
        }
    }

    private fun onUpdateAction(action: WarrenUpdateAction) {
        when (action) {
            WarrenUpdateAction.CheckNow -> model.updates.checkForUpdates()
            WarrenUpdateAction.Download -> downloadUpdate()
            WarrenUpdateAction.OpenNotificationSettings -> openNotificationSettings()
            is WarrenUpdateAction.SetAutomatic -> {
                model.updates.setAutomatic(action.enabled)
                val notificationsEnabled = updateNotificationsEnabled()
                model.updates.setNotificationsEnabled(notificationsEnabled)
                if (action.enabled && Build.VERSION.SDK_INT >= 33 && !notificationsEnabled && !permissionAsked(this)) {
                    markPermissionAsked(this)
                    notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            is WarrenUpdateAction.SelectChannel -> model.updates.selectChannel(action.channel)
        }
    }

    private fun downloadUpdate() {
        val url = model.updates.availableDownloadUrl() ?: return
        try {
            startActivity(Intent(Intent.ACTION_VIEW, url.toUri()))
            model.updates.clearErrorIf(WarrenUpdateError.NO_BROWSER)
        } catch (_: ActivityNotFoundException) {
            model.updates.setError(WarrenUpdateError.NO_BROWSER)
        }
    }

    private fun openNotificationSettings() {
        val appIntent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
        if (!appNotificationsEnabled()) {
            runCatching { startActivity(appIntent) }
            return
        }
        val channelIntent = Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
            .putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            .putExtra(Settings.EXTRA_CHANNEL_ID, UPDATE_NOTIFICATION_CHANNEL)
        if (runCatching { startActivity(channelIntent) }.isFailure) runCatching { startActivity(appIntent) }
    }

    private fun connect() {
        if (model.screen.value.canConnect && runCatching { WarrenVpnService.connect(this) }.isFailure) {
            model.error(WarrenError.VPN_FAILED)
        }
    }

    private fun addTile() {
        if (Build.VERSION.SDK_INT < 33) return
        model.error(null)
        getSystemService(StatusBarManager::class.java).requestAddTileService(
            ComponentName(this, WarrenTile::class.java), getString(R.string.app_name),
            Icon.createWithResource(this, R.drawable.ic_warren_vpn), mainExecutor,
        ) { result ->
            when (result) {
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED,
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> model.update { copy(tileAdded = true) }
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED -> Unit
                else -> model.error(WarrenError.TILE_FAILED)
            }
        }
    }
}

internal data class Screen(
    val profile: Profile? = null,
    val busy: Boolean = true,
    val replacing: Boolean = false,
    val pending: Boolean = false,
    val scanner: Boolean = false,
    val torch: Boolean? = null,
    val tileAdded: Boolean = false,
    val error: WarrenError? = null,
) {
    val canReadCode get() = !busy && !pending && (profile == null || replacing)
    val canConnect get() = !busy && !replacing && profile != null

    fun ui(
        vpn: VpnStatus,
        acceptExternalRoutes: Boolean = true,
        acceptDns: Boolean = true,
        exitAllowLan: Boolean = false,
    ): WarrenUiState {
        if (profile == null || replacing) {
            return if (scanner) WarrenUiState.Scanner(torch, busy, error)
            else WarrenUiState.Enrollment(busy, error, replacing, pending)
        }
        val dns = vpn.dns?.takeIf { it.hasContent }
        val connected = vpn.phase == Phase.CONNECTED
        return WarrenUiState.Home(
            status = vpn.phase,
            server = profile.server,
            routes = when {
                vpn.peers != null -> WarrenRoutes.Ready(vpn.peers, vpn.externalRoutes, dns)
                vpn.routesLoading || vpn.phase == Phase.CONNECTING || vpn.phase == Phase.RECOVERING -> WarrenRoutes.Loading
                else -> WarrenRoutes.Unavailable
            },
            acceptExternalRoutes = acceptExternalRoutes,
            acceptDns = acceptDns,
            hasActiveExternalRoutes = vpn.externalRoutes.any { it.status == ExternalRouteStatus.ACTIVE },
            dnsDomain = dns?.domain,
            hasActiveDns = dns?.active == true,
            exitNodeState = if (connected) vpn.exitNodeState else ExitNodeState.Off,
            availableExitNodes = if (connected) vpn.exitNodes else emptyList(),
            exitAllowLan = exitAllowLan,
            canAddTile = !tileAdded && Build.VERSION.SDK_INT >= 33,
            error = error ?: if (vpn.failed) WarrenError.VPN_FAILED else null,
        )
    }
}

class WarrenModel(private val application: Application) : AndroidViewModel(application) {
    private val store = ProfileStore(application)
    internal val screen = MutableStateFlow(Screen())
    private val installedVersion = application.installedVersion()
    internal val updates = UpdateController(
        scope = viewModelScope,
        installedVersion = installedVersion,
        installedVersionCode = application.installedVersionCode(),
        initialChannel = updateChannel(application, installedVersion),
        initialAutomatic = automaticChecks(application),
        initialNotificationsEnabled = application.updateNotificationsEnabled(),
        loadRelease = ::latestRelease,
        onPersistAutomatic = { enabled ->
            setAutomaticChecks(application, enabled)
            UpdateWorker.schedule(application, enabled)
        },
        onPersistChannel = { channel ->
            setUpdateChannel(application, channel)
            clearSkippedVersion(application)
            cancelUpdateNotification(application)
        },
    )

    init {
        WarrenTile.requestUpdate(application)
        UpdateWorker.sync(application)
        viewModelScope.launch {
            val loaded = withContext(Dispatchers.IO) { runCatching { store.enrollmentState() } }
            val (profile, pending) = loaded.getOrNull() ?: (null to false)
            SystemTelemetry.updateProfile(profile)
            update {
                copy(profile = profile, busy = pending, pending = pending, replacing = pending && profile != null,
                    error = if (loaded.isFailure) WarrenError.ENROLLMENT_FAILED else null)
            }
            if (profile != null && WarrenVpnService.status.value.phase == Phase.OFF) {
                withContext(Dispatchers.IO) { runCatching { WarrenVpnService.restore(application) } }
            }
            if (pending) submitPending()
        }
    }

    internal fun update(change: Screen.() -> Screen) { screen.value = screen.value.change() }
    internal fun error(value: WarrenError?) = update { copy(error = value) }

    internal fun clearDiagnostics() {
        viewModelScope.launch { DiagnosticsLog.clear(application) }
    }

    internal fun replaceProfile() {
        if (screen.value.canConnect) update { copy(replacing = true, error = null) }
    }

    internal fun retryEnrollment() {
        if (screen.value.busy || !screen.value.pending) return
        update { copy(busy = true, error = null) }
        viewModelScope.launch { submitPending() }
    }

    internal fun cancelEnrollment() {
        if (screen.value.busy) return
        update { copy(busy = true) }
        viewModelScope.launch {
            val cleared = withContext(Dispatchers.IO) { runCatching { store.cancelEnrollment() } }
            if (cleared.isSuccess) update { copy(busy = false, pending = false, replacing = false, error = null) }
            else enrollmentFailed(WarrenError.ENROLLMENT_FAILED)
        }
    }

    internal fun enrollFromCamera(code: String) {
        if (!screen.value.canReadCode || !screen.value.scanner) return
        update { copy(busy = true, error = null) }
        viewModelScope.launch { enroll(code) }
    }

    internal fun enrollFromPhoto(uri: Uri) {
        if (!screen.value.canReadCode) return
        update { copy(busy = true, error = null) }
        viewModelScope.launch {
            val code = try {
                scanPhoto(application, uri)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                update { copy(busy = false, error = WarrenError.PHOTO_UNREADABLE) }
                return@launch
            }
            if (code == null) update { copy(busy = false, error = WarrenError.QR_NOT_FOUND) }
            else enroll(code)
        }
    }

    private suspend fun enroll(code: String) {
        val data = runCatching { Enrollment.parse(code) }.getOrNull()
        if (data == null) {
            enrollmentFailed(WarrenError.INVALID_CODE)
            return
        }
        try {
            withContext(Dispatchers.IO) { store.beginEnrollment(AgentClient.prepareEnrollment(data)) }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            enrollmentFailed(WarrenError.ENROLLMENT_FAILED)
            return
        } finally {
            data.token.fill(0)
        }
        update { copy(pending = true, scanner = false, torch = null) }
        submitPending()
    }

    private suspend fun submitPending() {
        var pending: PendingEnrollment? = null
        try {
            val transaction = withContext(Dispatchers.IO) { store.pendingEnrollment() }
            pending = transaction
            val profile = AgentClient.enroll(transaction)
            WarrenVpnService.replaceProfile(store, transaction, profile)
            ConnectionPrefs.selectedExitNode.set(application, "")
            SystemTelemetry.updateProfile(profile)
            update { copy(profile = profile, busy = false, pending = false, replacing = false, error = null) }
        } catch (e: CancellationException) {
            throw e
        } catch (e: AgentException) {
            enrollmentFailed(when (e.failure) {
                AgentFailure.TOKEN -> WarrenError.EXPIRED_CODE
                AgentFailure.NETWORK -> WarrenError.SERVER_UNREACHABLE
                AgentFailure.SERVER_UPGRADE -> WarrenError.SERVER_UPGRADE
                else -> WarrenError.ENROLLMENT_FAILED
            })
        } catch (_: Exception) {
            enrollmentFailed(WarrenError.ENROLLMENT_FAILED)
        } finally {
            pending?.token?.fill(0)
        }
    }

    private fun enrollmentFailed(error: WarrenError) =
        update { copy(busy = false, scanner = false, torch = null, error = error) }
}
