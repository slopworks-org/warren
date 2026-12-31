package org.slopworks.warren.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier

private enum class AppOverlay { UPDATES, DIAGNOSTICS }

@Composable
internal fun WarrenApp(
    state: WarrenUiState,
    onAction: (WarrenAction) -> Unit,
    updates: WarrenUpdates,
    onUpdateAction: (WarrenUpdateAction) -> Unit,
    diagnostics: WarrenDiagnostics,
    onDiagnosticsAction: (WarrenDiagnosticsAction) -> Unit,
    modifier: Modifier = Modifier,
    cameraPreview: @Composable () -> Unit = {},
) {
    var overlay by rememberSaveable { mutableStateOf<AppOverlay?>(null) }
    LaunchedEffect(state) {
        if (state is WarrenUiState.Scanner) overlay = null
    }
    BackHandler(enabled = overlay != null && state !is WarrenUiState.Scanner) { overlay = null }
    WarrenTheme {
        Surface(modifier.fillMaxSize()) {
            Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                if (overlay != null && state !is WarrenUiState.Scanner) {
                    when (overlay) {
                        AppOverlay.UPDATES -> UpdatesScreen(updates, onUpdateAction, onBack = { overlay = null })
                        AppOverlay.DIAGNOSTICS -> DiagnosticsScreen(diagnostics, onDiagnosticsAction, onBack = { overlay = null })
                        null -> Unit
                    }
                } else when (state) {
                    is WarrenUiState.Enrollment -> EnrollmentScreen(
                        state,
                        onAction,
                        onUpdates = { overlay = AppOverlay.UPDATES },
                        onDiagnostics = { overlay = AppOverlay.DIAGNOSTICS },
                    )
                    is WarrenUiState.Scanner -> ScannerScreen(state, onAction, cameraPreview)
                    is WarrenUiState.Home -> PairedScreens(
                        state,
                        onAction,
                        diagnosticsEnabled = diagnostics.enabled,
                        onUpdates = { overlay = AppOverlay.UPDATES },
                        onDiagnostics = { overlay = AppOverlay.DIAGNOSTICS },
                    )
                }
            }
        }
    }
}

@Composable
private fun PairedScreens(
    state: WarrenUiState.Home,
    onAction: (WarrenAction) -> Unit,
    diagnosticsEnabled: Boolean,
    onUpdates: () -> Unit,
    onDiagnostics: () -> Unit,
) {
    var routesOpen by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(state.status) {
        if (state.status != WarrenVpnStatus.CONNECTED) routesOpen = false
    }
    val showRoutes = routesOpen && state.status == WarrenVpnStatus.CONNECTED
    BackHandler(enabled = showRoutes) { routesOpen = false }

    if (showRoutes) {
        RoutesScreen(
            routes = state.routes,
            acceptExternalRoutes = state.acceptExternalRoutes,
            acceptDns = state.acceptDns,
            exitNodeState = state.exitNodeState,
            availableExitNodes = state.availableExitNodes,
            exitAllowLan = state.exitAllowLan,
            onAction = onAction,
            onBack = { routesOpen = false },
        )
    } else {
        HomeScreen(
            state,
            onAction,
            diagnosticsEnabled = diagnosticsEnabled,
            onRoutes = { routesOpen = true },
            onUpdates = onUpdates,
            onDiagnostics = onDiagnostics,
        )
    }
}
