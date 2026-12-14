package org.slopworks.warren.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.slopworks.warren.R

@Composable
internal fun UpdatesScreen(
    updates: WarrenUpdates,
    onAction: (WarrenUpdateAction) -> Unit,
    onBack: () -> Unit,
) {
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        BackBar(onBack = onBack)
        Column(
            Modifier.widthIn(max = 560.dp)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = 15.dp, end = 15.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(R.string.warren_ui_updates),
                Modifier.padding(start = 5.dp, top = 16.dp, bottom = 8.dp).semantics { heading() },
                style = MaterialTheme.typography.headlineLarge,
            )
            AutomaticChecksSection(updates.automatic, onAction)
            if (updates.automatic == true && !updates.notificationsEnabled) {
                NotificationAdvisoryCard(onAction)
            }
            ChannelSection(updates.channel, onAction)
            StatusCard(updates, onAction)
        }
    }
}

@Composable
private fun AutomaticChecksSection(
    automatic: Boolean?,
    onAction: (WarrenUpdateAction) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    if (automatic == null) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = colors.surfaceContainerHigh,
            contentColor = colors.onSurface,
        ) {
            Column(
                Modifier.fillMaxWidth().padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = colors.surfaceContainer,
                        contentColor = colors.primary,
                    ) {
                        Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                            WarrenIcon(R.drawable.warren_ui_info, Modifier.size(22.dp))
                        }
                    }
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            stringResource(R.string.warren_ui_updates_consent_title),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            stringResource(R.string.warren_ui_updates_consent_body),
                            color = colors.onSurfaceVariant,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = { onAction(WarrenUpdateAction.SetAutomatic(false)) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shapes = ButtonDefaults.shapes(),
                    ) {
                        Text(stringResource(R.string.warren_ui_updates_consent_no))
                    }
                    Button(
                        onClick = { onAction(WarrenUpdateAction.SetAutomatic(true)) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shapes = ButtonDefaults.shapes(),
                    ) {
                        Text(stringResource(R.string.warren_ui_updates_consent_yes))
                    }
                }
            }
        }
    } else {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Surface(
                modifier = Modifier.fillMaxWidth()
                    .clip(RoundedCornerShape(percent = 50))
                    .toggleable(
                        value = automatic,
                        role = Role.Switch,
                        onValueChange = { onAction(WarrenUpdateAction.SetAutomatic(it)) },
                    ),
                shape = RoundedCornerShape(percent = 50),
                color = if (automatic) colors.primary else colors.surfaceContainerHigh,
                contentColor = if (automatic) colors.onPrimary else colors.onSurface,
            ) {
                Row(
                    Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 20.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        stringResource(R.string.warren_ui_updates_auto),
                        Modifier.weight(1f),
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Switch(
                        checked = automatic,
                        onCheckedChange = null,
                        modifier = Modifier.clearAndSetSemantics {},
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = colors.primary,
                            checkedTrackColor = colors.onPrimary,
                            checkedBorderColor = Color.Transparent,
                        ),
                    )
                }
            }
            Text(
                stringResource(R.string.warren_ui_updates_auto_detail),
                Modifier.padding(horizontal = 18.dp),
                color = colors.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun NotificationAdvisoryCard(onAction: (WarrenUpdateAction) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(24.dp),
        color = colors.secondaryContainer,
        contentColor = colors.onSecondaryContainer,
    ) {
        Column(
            Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                WarrenIcon(R.drawable.warren_ui_notifications, Modifier.size(22.dp))
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        stringResource(R.string.warren_ui_updates_notifications_off),
                        style = MaterialTheme.typography.titleSmall,
                    )
                    Text(
                        stringResource(R.string.warren_ui_updates_notifications_off_detail),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            OutlinedButton(
                onClick = { onAction(WarrenUpdateAction.OpenNotificationSettings) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shapes = ButtonDefaults.shapes(),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onSecondaryContainer),
                border = BorderStroke(1.dp, colors.onSecondaryContainer.copy(alpha = 0.35f)),
            ) {
                Text(stringResource(R.string.warren_ui_updates_notification_settings))
            }
        }
    }
}

@Composable
private fun ChannelSection(
    selectedChannel: WarrenUpdateChannel,
    onAction: (WarrenUpdateAction) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(28.dp),
        color = colors.surfaceContainer,
        contentColor = colors.onSurface,
    ) {
        Column(
            Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                stringResource(R.string.warren_ui_updates_channel),
                Modifier.padding(bottom = 4.dp).semantics { heading() },
                color = colors.onSurfaceVariant,
                style = MaterialTheme.typography.titleSmall,
            )
            ChannelRow(
                title = stringResource(R.string.warren_ui_updates_channel_release),
                detail = stringResource(R.string.warren_ui_updates_channel_release_detail),
                selected = selectedChannel == WarrenUpdateChannel.RELEASE,
                onClick = { onAction(WarrenUpdateAction.SelectChannel(WarrenUpdateChannel.RELEASE)) },
            )
            ChannelRow(
                title = stringResource(R.string.warren_ui_updates_channel_main),
                detail = stringResource(R.string.warren_ui_updates_channel_main_detail),
                selected = selectedChannel == WarrenUpdateChannel.MAIN,
                onClick = { onAction(WarrenUpdateAction.SelectChannel(WarrenUpdateChannel.MAIN)) },
            )
        }
    }
}

@Composable
private fun ChannelRow(
    title: String,
    detail: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        RadioButton(
            selected = selected,
            onClick = null,
            modifier = Modifier.clearAndSetSemantics {},
        )
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(detail, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun StatusCard(
    updates: WarrenUpdates,
    onAction: (WarrenUpdateAction) -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val available = updates.availableVersion
    val (icon, iconContainer, iconTint) = when {
        updates.busy -> Triple(R.drawable.warren_ui_sync, colors.surfaceContainerHigh, colors.primary)
        available != null -> Triple(R.drawable.warren_ui_download, colors.primaryContainer, colors.onPrimaryContainer)
        updates.error != null -> Triple(R.drawable.warren_ui_info, colors.errorContainer, colors.onErrorContainer)
        updates.upToDate -> Triple(R.drawable.warren_ui_check, colors.primaryContainer, colors.onPrimaryContainer)
        else -> Triple(R.drawable.warren_ui_sync, colors.surfaceContainerHigh, colors.onSurfaceVariant)
    }
    val statusTitle = when {
        updates.busy -> stringResource(R.string.warren_ui_updates_checking)
        available != null -> stringResource(R.string.warren_ui_updates_available, available)
        updates.error != null -> stringResource(R.string.warren_ui_updates_error_title)
        updates.upToDate -> stringResource(R.string.warren_ui_updates_up_to_date)
        else -> stringResource(R.string.warren_ui_updates_idle)
    }

    Surface(
        shape = RoundedCornerShape(28.dp),
        color = colors.surfaceContainer,
        contentColor = colors.onSurface,
    ) {
        Column(
            Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(shape = RoundedCornerShape(14.dp), color = iconContainer, contentColor = iconTint) {
                    Box(Modifier.size(42.dp), contentAlignment = Alignment.Center) {
                        WarrenIcon(icon, Modifier.size(22.dp))
                    }
                }
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        statusTitle,
                        Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        stringResource(R.string.warren_ui_updates_version, updates.installedVersion),
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            if (updates.busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                if (available != null) {
                    Text(
                        stringResource(R.string.warren_ui_updates_previous_result, available),
                        color = colors.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            if (available != null) {
                Text(
                    stringResource(R.string.warren_ui_updates_available_detail),
                    color = colors.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            updates.error?.let { error ->
                val messageRes = when (error) {
                    WarrenUpdateError.CHECK_FAILED ->
                        if (available != null) R.string.warren_ui_updates_recheck_error
                        else R.string.warren_ui_updates_error
                    WarrenUpdateError.NO_BROWSER -> R.string.warren_ui_updates_no_browser
                }
                Surface(
                    Modifier.fillMaxWidth().semantics { liveRegion = LiveRegionMode.Polite },
                    shape = RoundedCornerShape(14.dp),
                    color = colors.errorContainer,
                    contentColor = colors.onErrorContainer,
                ) {
                    Text(
                        stringResource(messageRes),
                        Modifier.padding(horizontal = 13.dp, vertical = 10.dp),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
            val checkLabel = stringResource(
                if (updates.busy) R.string.warren_ui_updates_checking_button
                else R.string.warren_ui_updates_check_now,
            )
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (available != null) {
                    Button(
                        onClick = { onAction(WarrenUpdateAction.Download) },
                        enabled = !updates.busy,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shapes = ButtonDefaults.shapes(),
                    ) {
                        WarrenIcon(R.drawable.warren_ui_download, Modifier.size(20.dp))
                        Text(
                            stringResource(R.string.warren_ui_updates_download),
                            Modifier.padding(start = 8.dp),
                        )
                    }
                    OutlinedButton(
                        onClick = { onAction(WarrenUpdateAction.CheckNow) },
                        enabled = !updates.busy,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shapes = ButtonDefaults.shapes(),
                    ) {
                        Text(checkLabel)
                    }
                } else {
                    Button(
                        onClick = { onAction(WarrenUpdateAction.CheckNow) },
                        enabled = !updates.busy,
                        modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                        shapes = ButtonDefaults.shapes(),
                    ) {
                        Text(checkLabel)
                    }
                }
            }
        }
    }
}
