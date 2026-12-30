package org.slopworks.warren.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import java.util.Locale

@Composable
internal fun DiagnosticsScreen(
    diagnostics: WarrenDiagnostics,
    onAction: (WarrenDiagnosticsAction) -> Unit,
    onBack: () -> Unit,
) {
    Column(Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        BackBar(onBack = onBack)
        Column(
            Modifier.widthIn(max = 560.dp).fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = 15.dp, end = 15.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(R.string.warren_ui_diagnostics),
                Modifier.padding(start = 5.dp, top = 16.dp, bottom = 8.dp).semantics { heading() },
                style = MaterialTheme.typography.headlineLarge,
            )
            VerboseToggleSection(diagnostics.enabled, onAction)
            DiagnosticsStatusCard(diagnostics, onAction)
        }
    }
}

@Composable
private fun VerboseToggleSection(enabled: Boolean, onAction: (WarrenDiagnosticsAction) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        val pill = RoundedCornerShape(percent = 50)
        Surface(
            modifier = Modifier.fillMaxWidth().clip(pill)
                .toggleable(value = enabled, role = Role.Switch) { onAction(WarrenDiagnosticsAction.SetEnabled(it)) },
            shape = pill,
            color = if (enabled) colors.primary else colors.surfaceContainerHigh,
            contentColor = if (enabled) colors.onPrimary else colors.onSurface,
        ) {
            Row(
                Modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 20.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.warren_ui_diagnostics_verbose), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                Switch(
                    checked = enabled,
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
            stringResource(R.string.warren_ui_diagnostics_verbose_detail),
            Modifier.padding(horizontal = 18.dp),
            color = colors.onSurfaceVariant,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun DiagnosticsStatusCard(diagnostics: WarrenDiagnostics, onAction: (WarrenDiagnosticsAction) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val (iconContainer, iconTint) = if (diagnostics.enabled) {
        colors.primaryContainer to colors.onPrimaryContainer
    } else {
        colors.surfaceContainerHigh to colors.onSurfaceVariant
    }
    val statusTitle = stringResource(
        if (diagnostics.enabled) R.string.warren_ui_diagnostics_recording else R.string.warren_ui_diagnostics_idle,
    )
    val sizeText = if (diagnostics.logBytes > 0L) {
        stringResource(R.string.warren_ui_diagnostics_size, formatLogSize(diagnostics.logBytes))
    } else {
        stringResource(R.string.warren_ui_diagnostics_empty)
    }

    Surface(shape = RoundedCornerShape(28.dp), color = colors.surfaceContainer, contentColor = colors.onSurface) {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                IconTile(R.drawable.warren_ui_diagnostics, iconContainer, iconTint, size = 42.dp, iconSize = 22.dp, corner = 14.dp)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(statusTitle, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, style = MaterialTheme.typography.titleMedium)
                    Text(sizeText, color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
                }
            }
            if (diagnostics.busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            Text(
                stringResource(R.string.warren_ui_diagnostics_storage_note),
                color = colors.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            diagnostics.error?.let { error ->
                val messageRes = when (error) {
                    WarrenDiagnosticsError.EXPORT_FAILED -> R.string.warren_ui_diagnostics_error_export
                    WarrenDiagnosticsError.NO_SHARE_APP -> R.string.warren_ui_diagnostics_error_no_app
                }
                ErrorBanner(stringResource(messageRes), corner = 14.dp)
            }
            Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                MainAction(
                    label = stringResource(R.string.warren_ui_diagnostics_share),
                    icon = R.drawable.warren_ui_share,
                    onClick = { onAction(WarrenDiagnosticsAction.Share) },
                    enabled = !diagnostics.busy,
                )
                OutlinedButton(
                    onClick = { onAction(WarrenDiagnosticsAction.Clear) },
                    enabled = !diagnostics.busy && diagnostics.logBytes > 0L,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                    shapes = ButtonDefaults.shapes(),
                ) { Text(stringResource(R.string.warren_ui_diagnostics_clear)) }
            }
        }
    }
}

internal fun formatLogSize(bytes: Long): String = when {
    bytes < 1024L -> "$bytes B"
    bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0))
}
