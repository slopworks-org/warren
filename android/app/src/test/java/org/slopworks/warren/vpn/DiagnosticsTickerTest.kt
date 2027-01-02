package org.slopworks.warren.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticsTickerTest {
    @Test
    fun interactiveModeTicksEverySecondAndSnapshotsEveryFiveTicksForFiveMinutes() = runBlocking {
        val enabled = MutableStateFlow(true)
        val interactive = MutableStateFlow(true)
        var elapsedMs = 0L
        var drains = 0
        var snapshots = 0
        val waits = mutableListOf<Long>()
        val done = CompletableDeferred<Unit>()

        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            runDiagnosticsTicker(
                enabled = enabled,
                interactive = interactive,
                drainNativeLogs = {
                    drains++
                    if (drains + snapshots == 300) done.complete(Unit)
                },
                recordTelemetrySnapshot = {
                    snapshots++
                    if (drains + snapshots == 300) done.complete(Unit)
                },
                wait = { ms ->
                    if (elapsedMs >= 300_000L) {
                        CompletableDeferred<Unit>().await()
                    }
                    waits += ms
                    elapsedMs += ms
                },
            )
        }

        withTimeout(2_000L) { done.await() }
        job.cancelAndJoin()

        assertEquals(300_000L, elapsedMs)
        assertEquals(300, waits.size)
        assertTrue(waits.all { it == DIAG_INTERACTIVE_TICK_MS })
        assertEquals(240, drains)
        assertEquals(60, snapshots)
    }

    @Test
    fun screenOffModeSnapshotsEveryThirtySecondsWithoutSeparateDrainsForFiveMinutes() = runBlocking {
        val enabled = MutableStateFlow(true)
        val interactive = MutableStateFlow(false)
        var elapsedMs = 0L
        var drains = 0
        var snapshots = 0
        val waits = mutableListOf<Long>()
        val done = CompletableDeferred<Unit>()

        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            runDiagnosticsTicker(
                enabled = enabled,
                interactive = interactive,
                drainNativeLogs = { drains++ },
                recordTelemetrySnapshot = {
                    snapshots++
                    if (snapshots == 10) done.complete(Unit)
                },
                wait = { ms ->
                    if (elapsedMs >= 300_000L) {
                        CompletableDeferred<Unit>().await()
                    }
                    waits += ms
                    elapsedMs += ms
                },
            )
        }

        withTimeout(2_000L) { done.await() }
        job.cancelAndJoin()

        assertEquals(300_000L, elapsedMs)
        assertEquals(10, waits.size)
        assertTrue(waits.all { it == DIAG_SCREEN_OFF_TICK_MS })
        assertEquals(0, drains)
        assertEquals(10, snapshots)
    }

    @Test
    fun switchingToInteractiveCancelsScreenOffWaitImmediatelyAndResumesOneSecondTicks() = runBlocking {
        val enabled = MutableStateFlow(true)
        val interactive = MutableStateFlow(false)
        val enteredScreenOffWait = CompletableDeferred<Unit>()
        var screenOffWaitCancelled = false
        val firstInteractiveWait = CompletableDeferred<Unit>()
        val waits = mutableListOf<Long>()
        var drains = 0
        var snapshots = 0

        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            runDiagnosticsTicker(
                enabled = enabled,
                interactive = interactive,
                drainNativeLogs = { drains++ },
                recordTelemetrySnapshot = { snapshots++ },
                wait = { ms ->
                    waits += ms
                    if (ms == DIAG_SCREEN_OFF_TICK_MS) {
                        enteredScreenOffWait.complete(Unit)
                        try {
                            CompletableDeferred<Unit>().await()
                        } catch (e: CancellationException) {
                            screenOffWaitCancelled = true
                            throw e
                        }
                    } else {
                        if (!firstInteractiveWait.isCompleted) {
                            firstInteractiveWait.complete(Unit)
                        } else {
                            CompletableDeferred<Unit>().await()
                        }
                    }
                },
            )
        }

        withTimeout(2_000L) { enteredScreenOffWait.await() }
        interactive.value = true
        withTimeout(2_000L) { firstInteractiveWait.await() }
        yield()
        job.cancelAndJoin()

        assertTrue(screenOffWaitCancelled)
        assertEquals(listOf(DIAG_SCREEN_OFF_TICK_MS, DIAG_INTERACTIVE_TICK_MS, DIAG_INTERACTIVE_TICK_MS), waits)
        assertEquals(1, drains)
        assertEquals(0, snapshots)
    }

    @Test
    fun disabledDiagnosticsPerformsNoWaitsOrTicksRegardlessOfInteractivity() = runBlocking {
        val enabled = MutableStateFlow(false)
        val interactive = MutableStateFlow(true)
        var waits = 0
        var drains = 0
        var snapshots = 0

        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            runDiagnosticsTicker(
                enabled = enabled,
                interactive = interactive,
                drainNativeLogs = { drains++ },
                recordTelemetrySnapshot = { snapshots++ },
                wait = { waits++ },
            )
        }

        interactive.value = false
        yield()
        interactive.value = true
        yield()
        job.cancelAndJoin()

        assertEquals(0, waits)
        assertEquals(0, drains)
        assertEquals(0, snapshots)
    }
}
