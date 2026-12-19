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

    @Test
    fun parsesMultiCidrGatewaysAndRouteLabels() {
        val gw1Key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 8 })
        val gw2Key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        val wire = config +
            "relay_port=51821\n" +
            "relay_secret=" + "ab".repeat(32) + "\n" +
            "e2ee_peer=$gw1Key 192.168.1.3:52000 10.77.0.7/32,192.168.10.0/24,10.20.0.0/16 10\n" +
            "e2ee_peer=$gw2Key - 10.77.0.8/32,172.20.5.9/32 15\n" +
            "e2ee_route=10.77.0.7 192.168.10.0/24 Home LAN\n" +
            "e2ee_route=10.77.0.8 172.20.5.9/32\n"
        val relay = requireNotNull(AgentConfig.parse(Pairs.parse(wire)).relay)
        assertEquals(2, relay.peers.size)
        assertEquals(
            listOf(Prefix.parse("192.168.10.0/24"), Prefix.parse("10.20.0.0/16")),
            relay.peers[0].subnets,
        )
        assertEquals(listOf(Prefix.parse("172.20.5.9/32")), relay.peers[1].subnets)
        assertEquals(
            listOf(
                ExternalRoute(Ipv4.parse("10.77.0.7"), Prefix.parse("192.168.10.0/24"), "Home LAN"),
                ExternalRoute(Ipv4.parse("10.77.0.7"), Prefix.parse("10.20.0.0/16"), null),
                ExternalRoute(Ipv4.parse("10.77.0.8"), Prefix.parse("172.20.5.9/32"), null),
            ),
            relay.routes,
        )
        assertFalse(AgentConfig.bootstrapWire(wire).contains("e2ee_route"))
    }

    @Test
    fun rejectsInvalidSubnetCidrsOverlapsAndMismatchedRouteLabels() {
        val gw1Key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 8 })
        val gw2Key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        val base = config + "relay_port=51821\nrelay_secret=" + "ab".repeat(32) + "\n"

        // Prefix helper checks.
        val p24 = Prefix.parseSubnet("192.168.10.0/24")
        assertTrue(p24.isCanonical())
        assertEquals(Ipv4.parse("192.168.10.0"), p24.network())
        assertTrue(Prefix.parse("192.168.10.5/24").overlaps(p24))
        assertFalse(Prefix.parse("192.168.10.5/24").isCanonical())
        assertTrue(Prefix.parseSubnet("10.20.0.0/16").overlaps(Prefix.parseSubnet("10.20.1.0/24")))
        assertFalse(Prefix.parseSubnet("192.168.10.0/24").overlaps(Prefix.parseSubnet("192.168.11.0/24")))

        val invalidSubnets = listOf(
            "0.0.0.0/0",
            "10.0.0.0/7",
            "128.0.0.0/1",
            "192.168.10.1/24", // non-canonical
            "0.0.0.0/8",
            "0.10.0.0/16",
            "127.0.0.0/8",
            "127.0.1.0/24",
            "169.254.0.0/16",
            "169.254.10.0/24",
            "169.0.0.0/8", // overlaps link-local 169.254.0.0/16
            "224.0.0.0/8", // multicast
            "240.0.0.0/8", // reserved
            "255.255.255.255/32",
            "10.77.5.0/24", // inside hub.allowed (10.77.0.0/16)
            "10.0.0.0/8", // supernet of hub.allowed (10.77.0.0/16)
            "", // trailing comma
        )
        for (bad in invalidSubnets) {
            val wire = base + "e2ee_peer=$gw1Key - 10.77.0.7/32,$bad 10\n"
            assertThrows("Expected rejection for subnet $bad", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse(wire))
            }
        }

        // Overlapping subnets on the same peer.
        val samePeerOverlap = base + "e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.0.0/16,192.168.10.0/24 10\n"
        assertThrows(IllegalArgumentException::class.java) { AgentConfig.parse(Pairs.parse(samePeerOverlap)) }

        // Overlapping subnets across two gateways.
        val crossPeerOverlap = base +
            "e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.0.0/16 10\n" +
            "e2ee_peer=$gw2Key - 10.77.0.8/32,192.168.10.0/24 10\n"
        assertThrows(IllegalArgumentException::class.java) { AgentConfig.parse(Pairs.parse(crossPeerOverlap)) }

        // Mismatched / duplicate / malformed e2ee_route rows.
        val validPeer = base + "e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.10.0/24 10\n"
        val badRoutes = listOf(
            validPeer + "e2ee_route=10.77.0.8 192.168.10.0/24 Wrong GW\n",
            validPeer + "e2ee_route=10.77.0.7 192.168.11.0/24 Unknown CIDR\n",
            validPeer + "e2ee_route=10.77.0.7 192.168.10.0/24 First\ne2ee_route=10.77.0.7 192.168.10.0/24 Second\n",
            validPeer + "e2ee_route=10.77.0.7 192.168.10.0/24 ${"a".repeat(65)}\n",
            validPeer + "e2ee_route=10.77.0.7 192.168.10.0/24 bad\tcontrol\n",
        )
        for (bad in badRoutes) {
            assertThrows(IllegalArgumentException::class.java) { AgentConfig.parse(Pairs.parse(bad)) }
        }
        assertThrows(NoSuchElementException::class.java) {
            AgentConfig.parse(Pairs.parse(config + "e2ee_route=10.77.0.7 192.168.10.0/24 Stray\n"))
        }
    }

    @Test
    fun parsesSplitDnsConfigAndStripsDnsFromBootstrap() {
        val wire = config +
            "dns_domain=Warren.Internal.\n" +
            "dns_rule=Corp1.Local. 10.50.0.53,10.50.0.54:5353 Office DNS\n" +
            "dns_rule=lab 192.168.10.53\n" +
            "dns_host=NAS 10.77.0.4\n" +
            "dns_host=phone-1 10.77.0.3\n"
        val parsed = AgentConfig.parse(Pairs.parse(wire))
        assertEquals("warren.internal", parsed.dns.domain)
        assertEquals(
            listOf(
                DnsRule(
                    domain = "corp1.local",
                    nameservers = listOf(
                        DnsNameserver(Ipv4.parse("10.50.0.53"), 53),
                        DnsNameserver(Ipv4.parse("10.50.0.54"), 5353),
                    ),
                    label = "Office DNS",
                ),
                DnsRule(
                    domain = "lab",
                    nameservers = listOf(DnsNameserver(Ipv4.parse("192.168.10.53"), 53)),
                    label = null,
                ),
            ),
            parsed.dns.rules,
        )
        assertEquals(
            listOf(
                DnsHost("nas", Ipv4.parse("10.77.0.4")),
                DnsHost("phone-1", Ipv4.parse("10.77.0.3")),
            ),
            parsed.dns.hosts,
        )
        assertTrue(parsed.dns.hasContent)
        assertFalse(parsed.dns.isEmpty)

        val bootstrap = AgentConfig.bootstrapWire(wire)
        assertFalse(bootstrap.contains("dns_domain"))
        assertFalse(bootstrap.contains("dns_rule"))
        assertFalse(bootstrap.contains("dns_host"))
        assertTrue(AgentConfig.parse(Pairs.parse(bootstrap)).dns.isEmpty)
    }

    @Test
    fun rejectsInvalidDnsFields() {
        val invalidConfigs = listOf(
            // Duplicate dns_domain
            config + "dns_domain=a.internal\ndns_domain=b.internal\n",
            // Single-label internal domain
            config + "dns_domain=internal\n",
            // Bad domain syntax
            config + "dns_domain=-bad.internal\n",
            config + "dns_domain=bad_label.internal\n",
            // dns_host without dns_domain
            config + "dns_host=nas 10.77.0.4\n",
            // dns_host outside overlay
            config + "dns_domain=warren.internal\ndns_host=nas 192.168.1.5\n",
            // dns_host equal to control IP
            config + "dns_domain=warren.internal\ndns_host=hub 10.77.0.1\n",
            // Duplicate dns_host label
            config + "dns_domain=warren.internal\ndns_host=nas 10.77.0.4\ndns_host=NAS 10.77.0.5\n",
            // Invalid dns_host label
            config + "dns_domain=warren.internal\ndns_host=a.b 10.77.0.4\n",
            config + "dns_domain=warren.internal\ndns_host=-nas 10.77.0.4\n",
            // Rule domain collides with or is a subdomain of internal domain
            config + "dns_domain=warren.internal\ndns_rule=warren.internal 10.50.0.53\n",
            config + "dns_domain=warren.internal\ndns_rule=sub.warren.internal 10.50.0.53\n",
            config + "dns_domain=warren.internal\ndns_rule=a.b.warren.internal 10.50.0.53\n",
            // Duplicate rule domains
            config + "dns_rule=corp.local 10.50.0.53\ndns_rule=CORP.LOCAL. 10.60.0.53\n",
            // Nameserver equals control IP
            config + "dns_rule=corp.local 10.77.0.1\n",
            // >4 nameservers
            config + "dns_rule=corp.local 10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5\n",
            // Duplicate nameserver
            config + "dns_rule=corp.local 10.0.0.1,10.0.0.1:53\n",
            // Special-use IPv4 nameservers
            config + "dns_rule=corp.local 0.0.0.1\n",
            config + "dns_rule=corp.local 127.0.0.53\n",
            config + "dns_rule=corp.local 169.254.1.1\n",
            config + "dns_rule=corp.local 224.0.0.251\n",
            config + "dns_rule=corp.local 240.0.0.1\n",
            // Bad nameserver ports
            config + "dns_rule=corp.local 10.50.0.53:0\n",
            config + "dns_rule=corp.local 10.50.0.53:053\n",
            config + "dns_rule=corp.local 10.50.0.53:65536\n",
            // Overlong / control-char label (including leading control chars)
            config + "dns_rule=corp.local 10.50.0.53 ${"x".repeat(65)}\n",
            config + "dns_rule=corp.local 10.50.0.53 bad\tlabel\n",
            config + "dns_rule=corp.local 10.50.0.53 \tOffice\n",
        )
        for (bad in invalidConfigs) {
            assertThrows("Expected rejection for DNS config:\n$bad", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse(bad))
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            DnsRule.parse("corp.local 10.50.0.53 Office\t")
        }

        // Unrelated suffix sharing trailing characters (not a subdomain) remains allowed.
        val unrelated = AgentConfig.parse(
            Pairs.parse(config + "dns_domain=warren.internal\ndns_rule=notwarren.internal 10.50.0.53\n"),
        )
        assertEquals("notwarren.internal", unrelated.dns.rules.single().domain)
    }

    private companion object {
        const val token = "wrt_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
        const val config =
            "version=42\ndevice_id=3\nname=Android\naddress=10.77.0.3/16\ncontrol=10.77.0.1:7180\n" +
                "peer=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= hub.example:51820 10.77.0.0/16 25\n"
    }
}
