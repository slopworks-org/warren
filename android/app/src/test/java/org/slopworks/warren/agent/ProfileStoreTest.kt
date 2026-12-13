package org.slopworks.warren.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.FileNotFoundException
import java.util.Base64
import javax.crypto.KeyGenerator

class ProfileStoreTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun canConnectFastFallsBackToFileExistsUntilHintIsPopulated() {
        val file = folder.newFile("agent")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        var readyHint: Boolean? = null
        val store = ProfileStore(
            readBytes = { if (!file.exists()) throw FileNotFoundException() else file.readBytes() },
            writeBytes = file::writeBytes,
            key = { key },
            legacyWantsVpn = { false },
            fileExists = file::exists,
            readReadyHint = { readyHint },
            writeReadyHint = { readyHint = it },
        )
        assertTrue(store.canConnectFast())
        assertTrue(file.delete())
        assertFalse(store.canConnectFast())

        // Once the hint is present, canConnectFast returns it without touching file/crypto.
        val noIoStore = ProfileStore(
            readBytes = { error("must not read profile bytes") },
            writeBytes = { error("must not write profile bytes") },
            key = { error("must not touch keystore") },
            legacyWantsVpn = { false },
            fileExists = { error("must not stat file when hint is set") },
            readReadyHint = { false },
        )
        assertFalse(noIoStore.canConnectFast())
    }

    @Test
    fun canConnectFastTracksEnrollmentCancellationRetiringAndCompletion() {
        val file = folder.root.resolve("agent")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        var readyHint: Boolean? = null
        fun store() = ProfileStore(
            readBytes = { if (!file.exists()) throw FileNotFoundException() else file.readBytes() },
            writeBytes = file::writeBytes,
            key = { key },
            legacyWantsVpn = { false },
            fileExists = file::exists,
            readReadyHint = { readyHint },
            writeReadyHint = { readyHint = it },
        )

        // Unenrolled: false.
        assertFalse(store().canConnectFast())

        // Cancelled enrollment leaves `{}` on disk: still false.
        val firstPending = pendingEnrollment("req-1")
        store().beginEnrollment(firstPending)
        assertFalse(store().canConnectFast())
        store().cancelEnrollment()
        assertTrue(file.exists())
        assertFalse(store().canConnectFast())

        // Completed enrollment: true.
        val secondPending = pendingEnrollment("req-2")
        val profile = enrolledProfile()
        store().beginEnrollment(secondPending)
        store().completeEnrollment(secondPending, profile)
        assertTrue(store().canConnectFast())

        // Retiring during replacement: false.
        val replacementPending = pendingEnrollment("req-3")
        store().beginEnrollment(replacementPending)
        store().pauseForEnrollment(replacementPending)
        assertFalse(store().canConnectFast())

        // Completing replacement restores readiness: true.
        store().completeEnrollment(replacementPending, profile)
        assertTrue(store().canConnectFast())
    }

    @Test
    fun enableVpnIfEnrolledHandlesUnenrolledEnrolledAndRetiringStates() {
        val file = folder.root.resolve("agent")
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        var writes = 0
        fun store() = ProfileStore(
            readBytes = { if (!file.exists()) throw FileNotFoundException() else file.readBytes() },
            writeBytes = { bytes ->
                writes++
                file.writeBytes(bytes)
            },
            key = { key },
            legacyWantsVpn = { false },
            fileExists = file::exists,
        )

        // Unenrolled: returns false without writing.
        assertFalse(store().enableVpnIfEnrolled())
        assertFalse(store().wantsVpn)
        assertEquals(0, writes)

        // Enrolled with connected = false: sets wantsVpn = true and returns true.
        val firstPending = pendingEnrollment("req-1")
        val profile = enrolledProfile()
        store().beginEnrollment(firstPending)
        store().completeEnrollment(firstPending, profile)
        writes = 0

        assertTrue(store().enableVpnIfEnrolled())
        assertTrue(store().wantsVpn)
        assertEquals(1, writes)

        // Already enabled: returns true without rewriting.
        assertTrue(store().enableVpnIfEnrolled())
        assertEquals(1, writes)

        // Retiring profile during replacement: refuses to enable and returns false.
        val replacementPending = pendingEnrollment("req-2")
        store().beginEnrollment(replacementPending)
        store().pauseForEnrollment(replacementPending)
        assertFalse(store().enableVpnIfEnrolled())
        assertFalse(store().wantsVpn)
    }

    private fun pendingEnrollment(requestBody: String) = PendingEnrollment(
        server = "https://hub.example",
        privateKey = "a".repeat(64),
        token = ByteArray(24) { 3 },
        request = SignedRequest("nonce-$requestBody", requestBody),
    )

    private fun enrolledProfile(): Profile {
        val hubKey = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val wire = "version=1\ndevice_id=7\nname=Android\naddress=127.0.0.1/8\n" +
            "control=127.0.0.2:51820\npeer=$hubKey hub.example:51820 127.0.0.0/8 25\n"
        return Profile("https://hub.example", "a".repeat(64), AgentConfig.parse(Pairs.parse(wire)))
    }
}
