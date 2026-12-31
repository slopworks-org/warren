package org.slopworks.warren.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.slopworks.warren.R
import org.slopworks.warren.vpn.ExitNodeState

private enum class ConnectionSheet { ACTIONS, DETAILS }

@Composable
internal fun HomeScreen(
    state: WarrenUiState.Home,
    onAction: (WarrenAction) -> Unit,
    diagnosticsEnabled: Boolean,
    onRoutes: () -> Unit,
    onUpdates: () -> Unit,
    onDiagnostics: () -> Unit,
) {
    var sheet by rememberSaveable { mutableStateOf<ConnectionSheet?>(null) }
    var confirmReplacement by rememberSaveable { mutableStateOf(false) }
    val status = state.status
    val title = when (status) {
        WarrenVpnStatus.OFF -> R.string.warren_ui_off
        WarrenVpnStatus.CONNECTING -> R.string.warren_ui_connecting
        WarrenVpnStatus.CONNECTED -> R.string.warren_ui_connected
        WarrenVpnStatus.RECOVERING -> R.string.warren_ui_recovering
        WarrenVpnStatus.DISCONNECTING -> R.string.warren_ui_disconnecting
    }

    Column(Modifier.fillMaxSize()) {
        BrandBar {
            IconButton(onClick = { sheet = ConnectionSheet.ACTIONS }) {
                WarrenIcon(R.drawable.warren_ui_more, label = stringResource(R.string.warren_ui_connection_actions))
            }
        }
        Landing(stringResource(title), illustration = { TunnelIllustration(status) }) {
            state.error?.let { ErrorMessage(it, Modifier.padding(bottom = 4.dp)) }
            if (status == WarrenVpnStatus.CONNECTED) {
                when (val exit = state.exitNodeState) {
                    is ExitNodeState.Unavailable -> HomeExitUnavailableBanner(
                        selectedIp = exit.selectedIp,
                        onTurnOff = { onAction(WarrenAction.SelectExitNode(null)) },
                    )
                    is ExitNodeState.Active -> HomeExitActiveChip(
                        label = exit.node.name.ifBlank { exit.node.overlayIp },
                        onClick = onRoutes,
                    )
                    ExitNodeState.Off -> Unit
                }
            }
            val off = status == WarrenVpnStatus.OFF
            MainAction(
                label = stringResource(if (off || status == WarrenVpnStatus.CONNECTING) R.string.warren_ui_connect else R.string.warren_ui_disconnect),
                icon = R.drawable.warren_ui_power,
                onClick = { onAction(if (off) WarrenAction.CONNECT else WarrenAction.DISCONNECT) },
                enabled = status != WarrenVpnStatus.CONNECTING && status != WarrenVpnStatus.DISCONNECTING,
                colors = if (status == WarrenVpnStatus.RECOVERING) {
                    ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.secondary,
                        contentColor = MaterialTheme.colorScheme.onSecondary,
                    )
                } else ButtonDefaults.buttonColors(),
            )
            if (status == WarrenVpnStatus.CONNECTED) {
                SecondaryAction(stringResource(R.string.warren_ui_routes), R.drawable.warren_ui_lan, onRoutes)
            }
        }
    }

    val closeSheet = { sheet = null }
    when (sheet) {
        ConnectionSheet.ACTIONS -> WarrenSheet(stringResource(R.string.warren_ui_connection), closeSheet) {
            ActionRow(R.drawable.warren_ui_info, stringResource(R.string.warren_ui_details)) { sheet = ConnectionSheet.DETAILS }
            ActionRow(R.drawable.warren_ui_qr, stringResource(R.string.warren_ui_replace_profile)) {
                closeSheet()
                confirmReplacement = true
            }
            if (state.canAddTile) {
                ActionRow(R.drawable.warren_ui_tile, stringResource(R.string.warren_ui_add_tile)) {
                    closeSheet()
                    onAction(WarrenAction.ADD_TILE)
                }
            }
            ActionRow(
                R.drawable.warren_ui_diagnostics,
                stringResource(
                    if (diagnosticsEnabled) R.string.warren_ui_diagnostics_active_row
                    else R.string.warren_ui_diagnostics,
                ),
            ) {
                closeSheet()
                onDiagnostics()
            }
            ActionRow(R.drawable.warren_ui_download, stringResource(R.string.warren_ui_updates)) {
                closeSheet()
                onUpdates()
            }
        }
        ConnectionSheet.DETAILS -> ConnectionDetailsSheet(
            state = state,
            onAction = onAction,
            onOpenRoutes = if (status == WarrenVpnStatus.CONNECTED) {
                { closeSheet(); onRoutes() }
            } else null,
            onDismiss = closeSheet,
        )
        null -> Unit
    }
    if (confirmReplacement) {
        AlertDialog(
            onDismissRequest = { confirmReplacement = false },
            title = { Text(stringResource(R.string.warren_ui_replace_profile)) },
            text = { Text(stringResource(R.string.warren_ui_replace_profile_detail)) },
            confirmButton = {
                TextButton(onClick = { confirmReplacement = false; onAction(WarrenAction.REPLACE_PROFILE) }) {
                    Text(stringResource(R.string.warren_ui_replace_confirm))
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmReplacement = false }) { Text(stringResource(R.string.warren_ui_cancel)) }
            },
        )
    }
}

@Composable
private fun ActionRow(icon: Int, title: String, onClick: () -> Unit) {
    Surface(onClick = onClick, shape = RoundedCornerShape(13.dp)) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(13.dp),
        ) {
            WarrenIcon(icon, Modifier.size(22.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(title, style = MaterialTheme.typography.bodyLarge)
        }
    }
}

@Composable
private fun HomeExitUnavailableBanner(selectedIp: String, onTurnOff: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp).semantics { liveRegion = LiveRegionMode.Polite },
        shape = RoundedCornerShape(14.dp),
        color = colors.errorContainer,
        contentColor = colors.onErrorContainer,
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 13.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(stringResource(R.string.warren_ui_exit_node_unavailable_title), style = MaterialTheme.typography.titleSmall)
                Text(
                    stringResource(R.string.warren_ui_exit_node_unavailable_detail, selectedIp),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            TextButton(onClick = onTurnOff) {
                Text(stringResource(R.string.warren_ui_exit_node_turn_off), color = colors.onErrorContainer)
            }
        }
    }
}

@Composable
private fun HomeExitActiveChip(label: String, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().padding(bottom = 4.dp),
        shape = RoundedCornerShape(14.dp),
        color = colors.surfaceContainer,
        contentColor = colors.onSurface,
    ) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            WarrenIcon(R.drawable.warren_ui_internet, Modifier.size(18.dp), tint = colors.primary)
            Text(
                stringResource(R.string.warren_ui_exit_node_active_banner, label),
                Modifier.weight(1f),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
private fun ConnectionDetailsSheet(
    state: WarrenUiState.Home,
    onAction: (WarrenAction) -> Unit,
    onOpenRoutes: (() -> Unit)?,
    onDismiss: () -> Unit,
) {
    val internetDescription = when (val exit = state.exitNodeState) {
        ExitNodeState.Off -> stringResource(R.string.warren_ui_direct)
        is ExitNodeState.Active -> stringResource(R.string.warren_ui_external_route_via, exit.node.name.ifBlank { exit.node.overlayIp })
        is ExitNodeState.Unavailable -> stringResource(R.string.warren_ui_exit_node_paused)
    }
    WarrenSheet(stringResource(R.string.warren_ui_connection_details), onDismiss) {
        DetailRow(R.drawable.warren_ui_cloud, stringResource(R.string.warren_ui_server), state.server)
        DetailRow(
            R.drawable.warren_ui_lan,
            stringResource(R.string.warren_ui_resources),
            stringResource(if (state.hasActiveExternalRoutes) R.string.warren_ui_through_vpn_with_external else R.string.warren_ui_through_vpn),
        )
        DetailRow(
            R.drawable.warren_ui_internet,
            stringResource(R.string.warren_ui_other_internet),
            internetDescription,
            onClick = onOpenRoutes,
        )
        DetailRow(
            icon = R.drawable.warren_ui_lan,
            title = stringResource(R.string.warren_ui_accept_external_routes),
            description = stringResource(R.string.warren_ui_accept_external_routes_detail),
            checked = state.acceptExternalRoutes,
            onCheckedChange = { onAction(if (it) WarrenAction.ENABLE_EXTERNAL_ROUTES else WarrenAction.DISABLE_EXTERNAL_ROUTES) },
        )
        DetailRow(
            icon = R.drawable.warren_ui_internet,
            title = stringResource(R.string.warren_ui_accept_dns),
            description = if (state.dnsDomain != null && state.hasActiveDns) {
                stringResource(R.string.warren_ui_accept_dns_domain_active, state.dnsDomain)
            } else stringResource(R.string.warren_ui_accept_dns_detail),
            checked = state.acceptDns,
            onCheckedChange = { onAction(if (it) WarrenAction.ENABLE_DNS else WarrenAction.DISABLE_DNS) },
        )
        DetailRow(R.drawable.warren_ui_sync, stringResource(R.string.warren_ui_auto_connect), stringResource(R.string.warren_ui_auto_connect_detail))
    }
}

@Composable
private fun DetailRow(
    icon: Int,
    title: String,
    description: String,
    checked: Boolean? = null,
    onCheckedChange: ((Boolean) -> Unit)? = null,
    onClick: (() -> Unit)? = null,
) {
    val colors = MaterialTheme.colorScheme
    val shape = RoundedCornerShape(14.dp)
    val content: @Composable () -> Unit = {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            IconTile(icon, colors.surfaceContainerHigh, colors.onSurfaceVariant, iconSize = 20.dp)
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(description, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            }
            if (checked != null) {
                Switch(checked = checked, onCheckedChange = null, modifier = Modifier.clearAndSetSemantics {})
            }
        }
    }
    if (onClick != null && checked == null) {
        Surface(onClick = onClick, shape = shape, color = colors.surfaceContainer, content = content)
    } else {
        val modifier = if (checked != null && onCheckedChange != null) {
            Modifier.fillMaxWidth().clip(shape).toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange)
        } else Modifier
        Surface(modifier = modifier, shape = shape, color = colors.surfaceContainer, content = content)
    }
}
