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

@Composable
internal fun WarrenApp(
    state: WarrenUiState,
    onAction: (WarrenAction) -> Unit,
    updates: WarrenUpdates,
    onUpdateAction: (WarrenUpdateAction) -> Unit,
    modifier: Modifier = Modifier,
    cameraPreview: @Composable () -> Unit = {},
) {
    var updatesOpen by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(state) {
        if (state is WarrenUiState.Scanner) updatesOpen = false
    }
    BackHandler(enabled = updatesOpen && state !is WarrenUiState.Scanner) { updatesOpen = false }
    WarrenTheme {
        Surface(modifier.fillMaxSize()) {
            Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                if (updatesOpen && state !is WarrenUiState.Scanner) {
                    UpdatesScreen(updates, onUpdateAction, onBack = { updatesOpen = false })
                } else when (state) {
                    is WarrenUiState.Enrollment -> EnrollmentScreen(state, onAction, onUpdates = { updatesOpen = true })
                    is WarrenUiState.Scanner -> ScannerScreen(state, onAction, cameraPreview)
                    is WarrenUiState.Home -> PairedScreens(state, onAction, onUpdates = { updatesOpen = true })
                }
            }
        }
    }
}

@Composable
private fun PairedScreens(
    state: WarrenUiState.Home,
    onAction: (WarrenAction) -> Unit,
    onUpdates: () -> Unit,
) {
    var routesOpen by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(state.status) {
        if (state.status != WarrenVpnStatus.CONNECTED) routesOpen = false
    }
    val showRoutes = routesOpen && state.status == WarrenVpnStatus.CONNECTED
    BackHandler(enabled = showRoutes) { routesOpen = false }

    if (showRoutes) {
        RoutesScreen(state.routes, state.acceptExternalRoutes, state.acceptDns, onAction, onBack = { routesOpen = false })
    } else {
        HomeScreen(state, onAction, onRoutes = { routesOpen = true }, onUpdates = onUpdates)
    }
}
