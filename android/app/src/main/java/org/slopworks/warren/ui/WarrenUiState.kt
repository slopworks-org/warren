package org.slopworks.warren.ui

import androidx.compose.runtime.Immutable
import org.slopworks.warren.updates.UpdateChannel
import org.slopworks.warren.vpn.DnsSnapshot
import org.slopworks.warren.vpn.ExternalRoutePath
import org.slopworks.warren.vpn.PeerPath

@Immutable
internal sealed interface WarrenUiState {
    data class Enrollment(
        val busy: Boolean = false,
        val error: WarrenError? = null,
        val replacing: Boolean = false,
        val pending: Boolean = false,
    ) : WarrenUiState

    /** Display after camera permission is granted. Null torch state means no torch is available. */
    data class Scanner(
        val torchEnabled: Boolean? = null,
        val busy: Boolean = false,
        val error: WarrenError? = null,
    ) : WarrenUiState

    data class Home(
        val status: WarrenVpnStatus,
        val server: String,
        val routes: WarrenRoutes = WarrenRoutes.Unavailable,
        val acceptExternalRoutes: Boolean = true,
        val acceptDns: Boolean = true,
        val hasActiveExternalRoutes: Boolean = false,
        val dnsDomain: String? = null,
        val hasActiveDns: Boolean = false,
        val canAddTile: Boolean = false,
        val error: WarrenError? = null,
    ) : WarrenUiState
}

internal enum class WarrenAction {
    CONNECT, DISCONNECT, SCAN_QR, CHOOSE_PHOTO, CLOSE_SCANNER, TOGGLE_TORCH,
    ADD_TILE, REPLACE_PROFILE, RETRY_ENROLLMENT, CANCEL_ENROLLMENT,
    ENABLE_EXTERNAL_ROUTES, DISABLE_EXTERNAL_ROUTES, ENABLE_DNS, DISABLE_DNS,
}

enum class WarrenVpnStatus { OFF, CONNECTING, CONNECTED, RECOVERING, DISCONNECTING }

@Immutable
internal sealed interface WarrenRoutes {
    data object Loading : WarrenRoutes
    data object Unavailable : WarrenRoutes

    @Immutable
    data class Ready(
        val peers: List<PeerPath>,
        val externalRoutes: List<ExternalRoutePath> = emptyList(),
        val dns: DnsSnapshot? = null,
    ) : WarrenRoutes
}

internal enum class WarrenError {
    CAMERA_DENIED, CAMERA_UNAVAILABLE, PHOTO_UNREADABLE, QR_NOT_FOUND,
    INVALID_CODE, EXPIRED_CODE, ENROLLMENT_FAILED, SERVER_UNREACHABLE,
    SERVER_UPGRADE, VPN_DENIED, VPN_FAILED, TILE_FAILED,
}

internal enum class WarrenUpdateError { CHECK_FAILED, NO_BROWSER }

@Immutable
internal data class WarrenUpdates(
    val installedVersion: String,
    val channel: UpdateChannel = UpdateChannel.RELEASE,
    val automatic: Boolean? = null,
    val notificationsEnabled: Boolean = true,
    val busy: Boolean = false,
    val availableVersion: String? = null,
    val upToDate: Boolean = false,
    val error: WarrenUpdateError? = null,
)

internal sealed interface WarrenUpdateAction {
    data object CheckNow : WarrenUpdateAction
    data object Download : WarrenUpdateAction
    data object OpenNotificationSettings : WarrenUpdateAction
    data class SetAutomatic(val enabled: Boolean) : WarrenUpdateAction
    data class SelectChannel(val channel: UpdateChannel) : WarrenUpdateAction
}

internal enum class WarrenDiagnosticsError { EXPORT_FAILED, NO_SHARE_APP }

@Immutable
internal data class WarrenDiagnostics(
    val enabled: Boolean = false,
    val logBytes: Long = 0L,
    val busy: Boolean = false,
    val error: WarrenDiagnosticsError? = null,
)

internal sealed interface WarrenDiagnosticsAction {
    data class SetEnabled(val enabled: Boolean) : WarrenDiagnosticsAction
    data object Share : WarrenDiagnosticsAction
    data object Clear : WarrenDiagnosticsAction
}
