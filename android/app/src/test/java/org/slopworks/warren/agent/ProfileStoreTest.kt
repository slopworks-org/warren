package org.slopworks.warren.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.slopworks.warren.base64Key
import java.io.File
import java.io.FileNotFoundException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class ProfileStoreTest {
    @get:Rule val folder = TemporaryFolder()

    private fun testKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun newStore(
        file: File,
        key: SecretKey,
        onWrite: (ByteArray) -> Unit = file::writeBytes,
        readHint: () -> Boolean? = { null },
        writeHint: (Boolean) -> Unit = {},
    ) = ProfileStore(
        readBytes = { if (!file.exists()) throw FileNotFoundException() else file.readBytes() },
        writeBytes = onWrite,
        key = { key },
        legacyWantsVpn = { false },
        fileExists = file::exists,
        readReadyHint = readHint,
        writeReadyHint = writeHint,
    )

    @Test
    fun canConnectFastFallsBackToFileExistsUntilHintIsPopulated() {
        val file = folder.newFile("agent")
        var hint: Boolean? = null
        val store = newStore(file, testKey(), readHint = { hint }, writeHint = { hint = it })
        assertTrue(store.canConnectFast())
        assertTrue(file.delete())
        assertFalse(store.canConnectFast())

        val noIoStore = ProfileStore(
            readBytes = { error("must not read") }, writeBytes = { error("must not write") },
            key = { error("must not touch keystore") }, legacyWantsVpn = { false },
            fileExists = { error("must not stat") }, readReadyHint = { false },
        )
        assertFalse(noIoStore.canConnectFast())
    }

    @Test
    fun canConnectFastTracksEnrollmentCancellationRetiringAndCompletion() {
        val file = folder.root.resolve("agent")
        val key = testKey()
        var hint: Boolean? = null
        fun store() = newStore(file, key, readHint = { hint }, writeHint = { hint = it })

        assertFalse(store().canConnectFast())

        store().beginEnrollment(pendingEnrollment("req-1"))
        assertFalse(store().canConnectFast())
        store().cancelEnrollment()
        assertTrue(file.exists())
        assertFalse(store().canConnectFast())

        val p2 = pendingEnrollment("req-2")
        val profile = enrolledProfile()
        store().beginEnrollment(p2)
        store().completeEnrollment(p2, profile)
        assertTrue(store().canConnectFast())

        val p3 = pendingEnrollment("req-3")
        store().beginEnrollment(p3)
        store().pauseForEnrollment(p3)
        assertFalse(store().canConnectFast())

        store().completeEnrollment(p3, profile)
        assertTrue(store().canConnectFast())
    }

    @Test
    fun enableVpnIfEnrolledHandlesUnenrolledEnrolledAndRetiringStates() {
        val file = folder.root.resolve("agent")
        val key = testKey()
        var writes = 0
        fun store() = newStore(file, key, onWrite = { writes++; file.writeBytes(it) })

        assertFalse(store().enableVpnIfEnrolled())
        assertFalse(store().wantsVpn)
        assertEquals(0, writes)

        val p1 = pendingEnrollment("req-1")
        store().beginEnrollment(p1)
        store().completeEnrollment(p1, enrolledProfile())
        writes = 0

        assertTrue(store().enableVpnIfEnrolled())
        assertTrue(store().wantsVpn)
        assertEquals(1, writes)

        assertTrue(store().enableVpnIfEnrolled())
        assertEquals(1, writes)

        val p2 = pendingEnrollment("req-2")
        store().beginEnrollment(p2)
        store().pauseForEnrollment(p2)
        assertFalse(store().enableVpnIfEnrolled())
        assertFalse(store().wantsVpn)
    }

    private fun pendingEnrollment(body: String) = PendingEnrollment(
        "https://hub.example", "a".repeat(64), ByteArray(24) { 3 }, SignedRequest("nonce-$body", body),
    )

    private fun enrolledProfile(): Profile {
        val wire = "version=1\ndevice_id=7\nname=Android\naddress=127.0.0.1/8\n" +
            "control=127.0.0.2:51820\npeer=${base64Key(1)} hub.example:51820 127.0.0.0/8 25\n"
        return Profile("https://hub.example", "a".repeat(64), AgentConfig.parse(Pairs.parse(wire)))
    }
}
