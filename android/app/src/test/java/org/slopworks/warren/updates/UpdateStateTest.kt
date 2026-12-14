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
import org.slopworks.warren.ui.WarrenUpdateChannel
import org.slopworks.warren.ui.WarrenUpdateError
import java.io.IOException

class UpdateStateTest {
    @Test
    fun channelSwitchClearsStaleResultAndStartsNewCheck() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            var persistedChannel: UpdateChannel? = null
            val controller = UpdateController(
                scope = scope,
                installedVersion = "0.4.0",
                installedVersionCode = 100L,
                initialChannel = UpdateChannel.RELEASE,
                initialAutomatic = true,
                initialNotificationsEnabled = true,
                loadRelease = { channel, _, _ ->
                    when (channel) {
                        UpdateChannel.RELEASE -> Release("0.4.1", "https://example.com/0.4.1.apk")
                        UpdateChannel.MAIN -> Release("0.4.0-main.105.g0012345", "https://example.com/main.apk")
                    }
                },
                onPersistChannel = { persistedChannel = it },
            )

            controller.checkForUpdates()
            assertEquals("0.4.1", controller.state.value.availableVersion)
            assertEquals("https://example.com/0.4.1.apk", controller.availableDownloadUrl())

            controller.selectChannel(UpdateChannel.MAIN)
            assertEquals(UpdateChannel.MAIN, persistedChannel)
            assertEquals(WarrenUpdateChannel.MAIN, controller.state.value.channel)
            assertEquals("0.4.0-main.105.g0012345", controller.state.value.availableVersion)
            assertEquals("https://example.com/main.apk", controller.availableDownloadUrl())
            assertFalse(controller.state.value.busy)
            assertFalse(controller.state.value.upToDate)
            assertNull(controller.state.value.error)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun staleCheckFromPreviousChannelCannotOverwriteNewChannelState() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            val releaseGate = CompletableDeferred<Release?>()
            val mainGate = CompletableDeferred<Release?>()
            val controller = UpdateController(
                scope = scope,
                installedVersion = "0.4.0",
                installedVersionCode = 100L,
                initialChannel = UpdateChannel.RELEASE,
                initialAutomatic = true,
                initialNotificationsEnabled = true,
                loadRelease = { channel, _, _ ->
                    when (channel) {
                        UpdateChannel.RELEASE -> withContext(NonCancellable) { releaseGate.await() }
                        UpdateChannel.MAIN -> mainGate.await()
                    }
                },
            )

            controller.checkForUpdates()
            assertTrue(controller.state.value.busy)

            controller.selectChannel(UpdateChannel.MAIN)
            assertEquals(WarrenUpdateChannel.MAIN, controller.state.value.channel)
            assertTrue(controller.state.value.busy)
            assertNull(controller.state.value.availableVersion)

            // Complete the stale RELEASE check with a version after switching to MAIN.
            releaseGate.complete(Release("0.9.9", "https://example.com/stale.apk"))
            assertEquals(WarrenUpdateChannel.MAIN, controller.state.value.channel)
            assertTrue(controller.state.value.busy)
            assertNull(controller.state.value.availableVersion)
            assertNull(controller.availableDownloadUrl())

            mainGate.complete(Release("0.4.0-main.105.g0012345", "https://example.com/main.apk"))
            assertFalse(controller.state.value.busy)
            assertEquals("0.4.0-main.105.g0012345", controller.state.value.availableVersion)
            assertEquals("https://example.com/main.apk", controller.availableDownloadUrl())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun recheckErrorPreservesPreviouslyFoundRelease() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            var shouldFail = false
            val controller = UpdateController(
                scope = scope,
                installedVersion = "0.4.0",
                installedVersionCode = 100L,
                initialChannel = UpdateChannel.RELEASE,
                initialAutomatic = false,
                initialNotificationsEnabled = true,
                loadRelease = { _, _, _ ->
                    if (shouldFail) throw IOException("offline")
                    Release("0.4.1", "https://example.com/0.4.1.apk")
                },
            )

            controller.checkForUpdates()
            assertEquals("0.4.1", controller.state.value.availableVersion)
            assertNull(controller.state.value.error)

            shouldFail = true
            controller.checkForUpdates()
            assertFalse(controller.state.value.busy)
            assertFalse(controller.state.value.upToDate)
            assertEquals(WarrenUpdateError.CHECK_FAILED, controller.state.value.error)
            assertEquals("0.4.1", controller.state.value.availableVersion)
            assertEquals("https://example.com/0.4.1.apk", controller.availableDownloadUrl())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun nullReleaseMarksUpToDateAndClearsAvailableVersion() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            var release: Release? = Release("0.4.1", "https://example.com/0.4.1.apk")
            val controller = UpdateController(
                scope = scope,
                installedVersion = "0.4.0",
                installedVersionCode = 100L,
                initialChannel = UpdateChannel.RELEASE,
                initialAutomatic = null,
                initialNotificationsEnabled = false,
                loadRelease = { _, _, _ -> release },
            )

            controller.checkForUpdates()
            assertEquals("0.4.1", controller.state.value.availableVersion)
            assertFalse(controller.state.value.upToDate)

            release = null
            controller.checkForUpdates()
            assertFalse(controller.state.value.busy)
            assertTrue(controller.state.value.upToDate)
            assertNull(controller.state.value.availableVersion)
            assertNull(controller.availableDownloadUrl())
            assertNull(controller.state.value.error)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun duplicateCheckWhileBusyIsIgnored() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            var calls = 0
            val gate = CompletableDeferred<Release?>()
            val controller = UpdateController(
                scope = scope,
                installedVersion = "0.4.0",
                installedVersionCode = 100L,
                initialChannel = UpdateChannel.RELEASE,
                initialAutomatic = true,
                initialNotificationsEnabled = true,
                loadRelease = { _, _, _ ->
                    calls++
                    gate.await()
                },
            )

            controller.checkForUpdates()
            controller.checkForUpdates()
            assertEquals(1, calls)
            gate.complete(null)
            assertTrue(controller.state.value.upToDate)
        } finally {
            scope.cancel()
        }
    }
}
