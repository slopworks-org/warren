package org.slopworks.warren.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolTest {
    @Test
    fun readsVersionedEnrollmentAndRejectsAnAmbiguousOrigin() {
        val qr = "warren://enroll?v=1&server=https%3A%2F%2Fhub.example%3A8443&token=$token"
        val enrollment = Enrollment.parse(qr)
        assertEquals("https://hub.example:8443", enrollment.server.toString())
        assertEquals((0..23).map(Int::toByte), enrollment.token.toList())
        assertThrows(IllegalArgumentException::class.java) { Enrollment.parse("$qr&server=https%3A%2F%2Fother.example") }
        assertThrows(IllegalArgumentException::class.java) { Enrollment.parse(qr.replace("https", "http")) }
    }

    @Test
    fun verifiesSignedReplyBeforeTrustingPeerAndRoutes() {
        val key = ByteArray(24) { it.toByte() }
        val nonce = "00112233445566778899aabbccddeeff"
        val mac = "0e7c70c7663b2cc2eb0e20a691f0b6a25e1b2bd0238eabccb86701f394b0904b"
        val wire = config + "mac=$mac\n"
        assertTrue(Registration.verify(key, nonce, Pairs.parse(wire)))
        assertFalse(Registration.verify(key, "11112233445566778899aabbccddeeff", Pairs.parse(wire)))
        assertFalse(Registration.verify(key, nonce, Pairs.parse(wire + "mac=$mac\n")))
        assertFalse(Registration.verify(key, nonce, Pairs.parse(wire.replace("hub.example", "other.example"))))
        val profile = AgentConfig.parse(Pairs.parse(wire))
        assertEquals(42uL, profile.version)
        assertEquals("fd77:6172:7265:6e00::a4d:3", profile.address.ip.probeAddress())
        assertFalse(profile.hub.allowed.single().contains(Ipv4.parse("1.1.1.1")))
        assertThrows(IllegalArgumentException::class.java) {
            AgentConfig.parse(Pairs.parse(config.replace("10.77.0.0/16", "0.0.0.0/0")))
        }
    }

    @Test
    fun enrollmentNegotiatesEncryptionBeforeTheFirstPoll() {
        val request = Registration.request(ByteArray(24), ByteArray(32) { 7 }, "phone", "android", "1")
        val fields = Pairs.parse(request.body)
        assertEquals("1", fields.one("e2ee"))
        val mac = javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(javax.crypto.spec.SecretKeySpec(ByteArray(18), "HmacSHA256"))
        }
        assertEquals(fields.one("mac"), mac.doFinal(
            ("warren-register-resumable-request-v1\n" + fields.encode("mac")).toByteArray(),
        ).hex())
        val bootstrap = AgentConfig.bootstrapWire(config + "e2ee=1\n")
        assertEquals("1", Pairs.parse(bootstrap).one("e2ee_required"))
        assertTrue(AgentConfig.parse(Pairs.parse(bootstrap)).requiresEncryption)
        assertEquals(bootstrap, AgentConfig.bootstrapWire(bootstrap))
    }

    @Test
    fun recoveryEnforcesTheOriginalRequestsEncryptionOptIn() {
        val token = ByteArray(24)
        val current = Registration.request(token, ByteArray(32) { 7 }, "phone", "android", "1")
        fun sign(message: String): String = javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(javax.crypto.spec.SecretKeySpec(ByteArray(18), "HmacSHA256"))
        }.doFinal(message.toByteArray()).hex()
        val oldFields = Pairs.parse(current.body).encode("mac").replace("e2ee=1\n", "")
        val oldMac = sign("warren-register-resumable-request-v1\n$oldFields")
        val legacy = SignedRequest(current.nonce, "${oldFields}mac=$oldMac\n")
        fun receipt(acks: String): Pairs {
            val body = config + "resume=1\n" + acks
            val signature = sign("warren-register-reply-v1\n${current.nonce}\n$body")
            return Pairs.parse(body + "mac=$signature\n")
        }
        assertTrue(Registration.verifyReceipt(token, legacy, receipt("")))
        assertTrue(Registration.verifyReceipt(token, current, receipt("e2ee=1\n")))
        for (fields in listOf("", "e2ee=0\n", "e2ee=1\ne2ee=1\n", "e2ee=0\ne2ee=1\n")) {
            assertFalse(Registration.verifyReceipt(token, current, receipt(fields)))
        }
    }

    @Test
    fun parsesPinnedPeersWithOrWithoutLanAndKeepsCredentialsOutOfBootstrap() {
        val key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 8 })
        val base = config + "relay_port=51821\nrelay_secret=" + "ab".repeat(32) + "\nhub_ip=10.77.0.4\n"
        for (endpoint in listOf("-", "192.168.1.3:52000")) {
            val wire = base + "e2ee_peer=$key $endpoint 10.77.0.7/32 10\n"
            val relay = requireNotNull(AgentConfig.parse(Pairs.parse(wire)).relay)
            assertEquals(51821, relay.port)
            assertEquals("10.77.0.7", relay.peers.single().address.toString())
            assertEquals(endpoint.takeUnless { it == "-" }, relay.peers.single().direct?.toString())
            assertFalse(AgentConfig.bootstrapWire(wire).contains("relay_secret"))
            assertThrows(IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse(wire + "hub_ip=10.77.0.7\n"))
            }
        }
        assertEquals(null, AgentConfig.parse(Pairs.parse(config)).relay)
    }

    private companion object {
        const val token = "wrt_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
        const val config =
            "version=42\ndevice_id=3\nname=Android\naddress=10.77.0.3/16\ncontrol=10.77.0.1:7180\n" +
                "peer=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= hub.example:51820 10.77.0.0/16 25\n"
    }
}
