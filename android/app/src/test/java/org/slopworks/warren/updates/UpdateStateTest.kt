package org.slopworks.warren.updates

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.ui.WarrenUpdateError
import java.io.IOException

class UpdateStateTest {
    private fun withController(
        initialAutomatic: Boolean? = true,
        initialNotificationsEnabled: Boolean = true,
        onPersistChannel: (UpdateChannel) -> Unit = {},
        loadRelease: suspend (UpdateChannel, String, Long) -> Release?,
        block: suspend (UpdateController) -> Unit,
    ) = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            block(
                UpdateController(
                    scope, "0.4.0", 100L, UpdateChannel.RELEASE,
                    initialAutomatic, initialNotificationsEnabled, loadRelease,
                    onPersistChannel = onPersistChannel,
                ),
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun channelSwitchClearsStaleResultAndStartsNewCheck() {
        var persisted: UpdateChannel? = null
        withController(
            onPersistChannel = { persisted = it },
            loadRelease = { ch, _, _ ->
                if (ch == UpdateChannel.RELEASE) Release("0.4.1", "https://example.com/0.4.1.apk")
                else Release("0.4.0-main.105.g0012345", "https://example.com/main.apk")
            },
        ) { c ->
            c.checkForUpdates()
            assertEquals("0.4.1", c.state.value.availableVersion)
            assertEquals("https://example.com/0.4.1.apk", c.availableDownloadUrl())

            c.selectChannel(UpdateChannel.MAIN)
            assertEquals(UpdateChannel.MAIN, persisted)
            assertEquals(UpdateChannel.MAIN, c.state.value.channel)
            assertEquals("0.4.0-main.105.g0012345", c.state.value.availableVersion)
            assertEquals("https://example.com/main.apk", c.availableDownloadUrl())
            assertFalse(c.state.value.busy)
            assertFalse(c.state.value.upToDate)
            assertNull(c.state.value.error)
        }
    }

    @Test
    fun staleCheckFromPreviousChannelCannotOverwriteNewChannelState() {
        val releaseGate = CompletableDeferred<Release?>()
        val mainGate = CompletableDeferred<Release?>()
        withController(
            loadRelease = { ch, _, _ ->
                if (ch == UpdateChannel.RELEASE) withContext(NonCancellable) { releaseGate.await() }
                else mainGate.await()
            },
        ) { c ->
            c.checkForUpdates()
            assertTrue(c.state.value.busy)

            c.selectChannel(UpdateChannel.MAIN)
            assertEquals(UpdateChannel.MAIN, c.state.value.channel)
            assertTrue(c.state.value.busy)
            assertNull(c.state.value.availableVersion)

            releaseGate.complete(Release("0.9.9", "https://example.com/stale.apk"))
            assertEquals(UpdateChannel.MAIN, c.state.value.channel)
            assertTrue(c.state.value.busy)
            assertNull(c.state.value.availableVersion)
            assertNull(c.availableDownloadUrl())

            mainGate.complete(Release("0.4.0-main.105.g0012345", "https://example.com/main.apk"))
            assertFalse(c.state.value.busy)
            assertEquals("0.4.0-main.105.g0012345", c.state.value.availableVersion)
            assertEquals("https://example.com/main.apk", c.availableDownloadUrl())
        }
    }

    @Test
    fun recheckErrorPreservesPreviouslyFoundRelease() {
        var shouldFail = false
        withController(
            initialAutomatic = false,
            loadRelease = { _, _, _ ->
                if (shouldFail) throw IOException("offline")
                Release("0.4.1", "https://example.com/0.4.1.apk")
            },
        ) { c ->
            c.checkForUpdates()
            assertEquals("0.4.1", c.state.value.availableVersion)
            assertNull(c.state.value.error)

            shouldFail = true
            c.checkForUpdates()
            assertFalse(c.state.value.busy)
            assertFalse(c.state.value.upToDate)
            assertEquals(WarrenUpdateError.CHECK_FAILED, c.state.value.error)
            assertEquals("0.4.1", c.state.value.availableVersion)
            assertEquals("https://example.com/0.4.1.apk", c.availableDownloadUrl())
        }
    }

    @Test
    fun nullReleaseMarksUpToDateAndClearsAvailableVersion() {
        var release: Release? = Release("0.4.1", "https://example.com/0.4.1.apk")
        withController(initialAutomatic = null, initialNotificationsEnabled = false, loadRelease = { _, _, _ -> release }) { c ->
            c.checkForUpdates()
            assertEquals("0.4.1", c.state.value.availableVersion)
            assertFalse(c.state.value.upToDate)

            release = null
            c.checkForUpdates()
            assertFalse(c.state.value.busy)
            assertTrue(c.state.value.upToDate)
            assertNull(c.state.value.availableVersion)
            assertNull(c.availableDownloadUrl())
            assertNull(c.state.value.error)
        }
    }

    @Test
    fun duplicateCheckWhileBusyIsIgnored() {
        var calls = 0
        val gate = CompletableDeferred<Release?>()
        withController(loadRelease = { _, _, _ -> calls++; gate.await() }) { c ->
            c.checkForUpdates()
            c.checkForUpdates()
            assertEquals(1, calls)
            gate.complete(null)
            assertTrue(c.state.value.upToDate)
        }
    }
}
