package org.slopworks.warren.ui

import androidx.compose.runtime.Immutable
import java.util.Collections

/** Snapshot supplied by the activity or its state holder. */
@Immutable
sealed interface WarrenUiState {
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
        val routes: WarrenRoutes = WarrenRoutes.Unavailable,
        val details: WarrenConnectionDetails? = null,
        val acceptExternalRoutes: Boolean = true,
        val acceptDns: Boolean = true,
        val canAddTile: Boolean = false,
        val error: WarrenError? = null,
    ) : WarrenUiState
}

/** Requests from the UI. The host reflects their actual results in [WarrenUiState]. */
enum class WarrenAction {
    CONNECT,
    DISCONNECT,
    SCAN_QR,
    CHOOSE_PHOTO,
    CLOSE_SCANNER,
    TOGGLE_TORCH,
    ADD_TILE,
    REPLACE_PROFILE,
    RETRY_ENROLLMENT,
    CANCEL_ENROLLMENT,
    ENABLE_EXTERNAL_ROUTES,
    DISABLE_EXTERNAL_ROUTES,
    ENABLE_DNS,
    DISABLE_DNS,
}

enum class WarrenVpnStatus {
    OFF,
    CONNECTING,
    CONNECTED,
    RECOVERING,
    DISCONNECTING,
}

/** Current route data. Only supply Ready when the active peer paths are known. */
@Immutable
sealed interface WarrenRoutes {
    data object Loading : WarrenRoutes
    data object Unavailable : WarrenRoutes

    class Ready(
        peers: Collection<WarrenPeer>,
        externalRoutes: Collection<WarrenExternalRoute> = emptyList(),
        val dns: WarrenDns? = null,
    ) : WarrenRoutes {
        val peers: List<WarrenPeer> = Collections.unmodifiableList(peers.toList())
        val externalRoutes: List<WarrenExternalRoute> = Collections.unmodifiableList(externalRoutes.toList())

        override fun equals(other: Any?): Boolean =
            other is Ready && peers == other.peers && externalRoutes == other.externalRoutes && dns == other.dns

        override fun hashCode(): Int {
            var result = peers.hashCode()
            result = 31 * result + externalRoutes.hashCode()
            result = 31 * result + (dns?.hashCode() ?: 0)
            return result
        }
    }
}

/** [id] is a unique, stable key within a route snapshot. */
@Immutable
data class WarrenPeer(
    val id: String,
    val name: String?,
    val address: String,
    val path: WarrenPath,
    val encrypted: Boolean = false,
    val hostname: String? = null,
)

@Immutable
data class WarrenDnsRule(
    val id: String,
    val domain: String,
    val nameservers: String,
    val label: String?,
    val status: WarrenDnsStatus,
)

enum class WarrenDnsStatus {
    ACTIVE,
    OPTED_OUT,
}

@Immutable
data class WarrenDns(
    val domain: String?,
    val active: Boolean,
    val rules: List<WarrenDnsRule> = emptyList(),
) {
    val hasContent: Boolean get() = domain != null || rules.isNotEmpty()
}

/** [id] is a unique, stable key within a route snapshot. */
@Immutable
data class WarrenExternalRoute(
    val id: String,
    val cidr: String,
    val label: String?,
    val gatewayName: String?,
    val gatewayAddress: String,
    val path: WarrenPath,
    val status: WarrenExternalRouteStatus,
)

enum class WarrenExternalRouteStatus {
    ACTIVE,
    OPTED_OUT,
    LOCAL_CONFLICT,
}

enum class WarrenPath {
    DIRECT,
    DIRECT_WIFI,
    RELAY,
    UNAVAILABLE,
}

/** Only enable the optional rows when their behavior is supported by the host. */
@Immutable
data class WarrenConnectionDetails(
    val server: String,
    val splitTunnel: Boolean = false,
    val reconnects: Boolean = false,
    val acceptExternalRoutes: Boolean = true,
    val hasActiveExternalRoutes: Boolean = false,
    val acceptDns: Boolean = true,
    val dnsDomain: String? = null,
    val hasActiveDns: Boolean = false,
)

enum class WarrenError {
    CAMERA_DENIED,
    CAMERA_UNAVAILABLE,
    PHOTO_UNREADABLE,
    QR_NOT_FOUND,
    INVALID_CODE,
    EXPIRED_CODE,
    ENROLLMENT_FAILED,
    SERVER_UNREACHABLE,
    SERVER_UPGRADE,
    VPN_DENIED,
    VPN_FAILED,
    TILE_FAILED,
}

enum class WarrenUpdateChannel {
    RELEASE,
    MAIN,
}

enum class WarrenUpdateError {
    CHECK_FAILED,
    NO_BROWSER,
}

@Immutable
data class WarrenUpdates(
    val installedVersion: String,
    val channel: WarrenUpdateChannel = WarrenUpdateChannel.RELEASE,
    val automatic: Boolean? = null,
    val notificationsEnabled: Boolean = true,
    val busy: Boolean = false,
    val availableVersion: String? = null,
    val upToDate: Boolean = false,
    val error: WarrenUpdateError? = null,
)

sealed interface WarrenUpdateAction {
    data object CheckNow : WarrenUpdateAction
    data object Download : WarrenUpdateAction
    data object OpenNotificationSettings : WarrenUpdateAction
    data class SetAutomatic(val enabled: Boolean) : WarrenUpdateAction
    data class SelectChannel(val channel: WarrenUpdateChannel) : WarrenUpdateAction
}
