package org.slopworks.warren.agent

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.BASE_CONFIG_WIRE
import org.slopworks.warren.base64Key
import org.slopworks.warren.parseTestConfig

class ProtocolTest {
    private fun hmacZero(message: String): String = javax.crypto.Mac.getInstance("HmacSHA256").apply {
        init(javax.crypto.spec.SecretKeySpec(ByteArray(18), "HmacSHA256"))
    }.doFinal(message.toByteArray()).hex()

    @Test
    fun readsVersionedEnrollmentAndRejectsAnAmbiguousOrigin() {
        val qr = "warren://enroll?v=1&server=https%3A%2F%2Fhub.example%3A8443&token=wrt_AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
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
        val wire = BASE_CONFIG_WIRE + "mac=$mac\n"
        assertTrue(Registration.verify(key, nonce, Pairs.parse(wire)))
        assertFalse(Registration.verify(key, "11112233445566778899aabbccddeeff", Pairs.parse(wire)))
        assertFalse(Registration.verify(key, nonce, Pairs.parse(wire + "mac=$mac\n")))
        assertFalse(Registration.verify(key, nonce, Pairs.parse(wire.replace("hub.example", "other.example"))))
        val profile = AgentConfig.parse(Pairs.parse(wire))
        assertEquals(42uL, profile.version)
        assertEquals("fd77:6172:7265:6e00::a4d:3", profile.address.ip.probeAddress())
        assertFalse(profile.hub.allowed.single().contains(Ipv4.parse("1.1.1.1")))
        assertThrows(IllegalArgumentException::class.java) {
            AgentConfig.parse(Pairs.parse(BASE_CONFIG_WIRE.replace("10.77.0.0/16", "0.0.0.0/0")))
        }
    }

    @Test
    fun enrollmentNegotiatesEncryptionBeforeTheFirstPoll() {
        val request = Registration.request(ByteArray(24), ByteArray(32) { 7 }, "phone", "android", "1")
        val fields = Pairs.parse(request.body)
        assertEquals("1", fields.one("e2ee"))
        assertEquals(fields.one("mac"), hmacZero("warren-register-resumable-request-v1\n" + fields.encode("mac")))
        val bootstrap = AgentConfig.bootstrapWire(BASE_CONFIG_WIRE + "e2ee=1\n")
        assertEquals("1", Pairs.parse(bootstrap).one("e2ee_required"))
        assertTrue(AgentConfig.parse(Pairs.parse(bootstrap)).requiresEncryption)
        assertEquals(bootstrap, AgentConfig.bootstrapWire(bootstrap))
    }

    @Test
    fun recoveryEnforcesTheOriginalRequestsEncryptionOptIn() {
        val token = ByteArray(24)
        val current = Registration.request(token, ByteArray(32) { 7 }, "phone", "android", "1")
        val oldFields = Pairs.parse(current.body).encode("mac").replace("e2ee=1\n", "")
        val legacy = SignedRequest(current.nonce, "${oldFields}mac=${hmacZero("warren-register-resumable-request-v1\n$oldFields")}\n")
        fun receipt(acks: String): Pairs {
            val body = BASE_CONFIG_WIRE + "resume=1\n" + acks
            return Pairs.parse(body + "mac=${hmacZero("warren-register-reply-v1\n${current.nonce}\n$body")}\n")
        }
        assertTrue(Registration.verifyReceipt(token, legacy, receipt("")))
        assertTrue(Registration.verifyReceipt(token, current, receipt("e2ee=1\n")))
        for (fields in listOf("", "e2ee=0\n", "e2ee=1\ne2ee=1\n", "e2ee=0\ne2ee=1\n")) {
            assertFalse(Registration.verifyReceipt(token, current, receipt(fields)))
        }
    }

    @Test
    fun parsesPinnedPeersWithOrWithoutLanAndKeepsCredentialsOutOfBootstrap() {
        val key = base64Key(8)
        val base = BASE_CONFIG_WIRE + "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\nhub_ip=10.77.0.4\n"
        for (endpoint in listOf("-", "192.168.1.3:52000")) {
            val wire = base + "e2ee_peer=$key $endpoint 10.77.0.7/32 10\n"
            val relay = requireNotNull(AgentConfig.parse(Pairs.parse(wire)).relay)
            assertEquals(51821, relay.port)
            assertEquals("10.77.0.7", relay.peers.single().address.toString())
            assertEquals(endpoint.takeUnless { it == "-" }, relay.peers.single().direct?.toString())
            assertFalse(AgentConfig.bootstrapWire(wire).contains("relay_secret"))
            assertThrows(IllegalArgumentException::class.java) { AgentConfig.parse(Pairs.parse(wire + "hub_ip=10.77.0.7\n")) }
        }
        assertEquals(null, parseTestConfig().relay)
    }

    @Test
    fun parsesMultiCidrGatewaysAndRouteLabels() {
        val wire = BASE_CONFIG_WIRE +
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
            "e2ee_peer=${base64Key(8)} 192.168.1.3:52000 10.77.0.7/32,192.168.10.0/24,10.20.0.0/16 10\n" +
            "e2ee_peer=${base64Key(9)} - 10.77.0.8/32,172.20.5.9/32 15\n" +
            "e2ee_route=10.77.0.7 192.168.10.0/24 Home LAN\ne2ee_route=10.77.0.8 172.20.5.9/32\n"
        val relay = requireNotNull(AgentConfig.parse(Pairs.parse(wire)).relay)
        assertEquals(2, relay.peers.size)
        assertEquals(listOf(Prefix.parse("192.168.10.0/24"), Prefix.parse("10.20.0.0/16")), relay.peers[0].subnets)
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
        val gw1Key = base64Key(8)
        val gw2Key = base64Key(9)
        val base = BASE_CONFIG_WIRE + "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n"

        val p24 = Prefix.parseSubnet("192.168.10.0/24")
        assertTrue(p24.isCanonical())
        assertEquals(Ipv4.parse("192.168.10.0"), p24.network())
        assertTrue(Prefix.parse("192.168.10.5/24").overlaps(p24))
        assertFalse(Prefix.parse("192.168.10.5/24").isCanonical())
        assertTrue(Prefix.parseSubnet("10.20.0.0/16").overlaps(Prefix.parseSubnet("10.20.1.0/24")))
        assertFalse(Prefix.parseSubnet("192.168.10.0/24").overlaps(Prefix.parseSubnet("192.168.11.0/24")))

        for (bad in listOf(
            "0.0.0.0/0", "10.0.0.0/7", "128.0.0.0/1", "192.168.10.1/24", "0.0.0.0/8", "0.10.0.0/16",
            "127.0.0.0/8", "127.0.1.0/24", "169.254.0.0/16", "169.254.10.0/24", "169.0.0.0/8",
            "224.0.0.0/8", "240.0.0.0/8", "255.255.255.255/32", "10.77.5.0/24", "10.0.0.0/8", "",
        )) {
            assertThrows("Expected rejection for $bad", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse("${base}e2ee_peer=$gw1Key - 10.77.0.7/32,$bad 10\n"))
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            AgentConfig.parse(Pairs.parse("${base}e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.0.0/16,192.168.10.0/24 10\n"))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AgentConfig.parse(Pairs.parse("${base}e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.0.0/16 10\ne2ee_peer=$gw2Key - 10.77.0.8/32,192.168.10.0/24 10\n"))
        }
        val validPeer = "${base}e2ee_peer=$gw1Key - 10.77.0.7/32,192.168.10.0/24 10\n"
        for (bad in listOf(
            "e2ee_route=10.77.0.8 192.168.10.0/24 Wrong GW\n",
            "e2ee_route=10.77.0.7 192.168.11.0/24 Unknown CIDR\n",
            "e2ee_route=10.77.0.7 192.168.10.0/24 First\ne2ee_route=10.77.0.7 192.168.10.0/24 Second\n",
            "e2ee_route=10.77.0.7 192.168.10.0/24 ${"a".repeat(65)}\n",
            "e2ee_route=10.77.0.7 192.168.10.0/24 bad\tcontrol\n",
        )) {
            assertThrows(IllegalArgumentException::class.java) { AgentConfig.parse(Pairs.parse(validPeer + bad)) }
        }
        assertThrows(NoSuchElementException::class.java) { parseTestConfig("e2ee_route=10.77.0.7 192.168.10.0/24 Stray\n") }
    }

    @Test
    fun parsesSplitDnsConfigAndStripsDnsFromBootstrap() {
        val wire = BASE_CONFIG_WIRE +
            "dns_domain=Warren.Internal.\n" +
            "dns_rule=Corp1.Local. 10.50.0.53,10.50.0.54:5353 Office DNS\n" +
            "dns_rule=lab 192.168.10.53\ndns_host=NAS 10.77.0.4\ndns_host=phone-1 10.77.0.3\n"
        val parsed = AgentConfig.parse(Pairs.parse(wire))
        assertEquals("warren.internal", parsed.dns.domain)
        assertEquals(
            listOf(
                DnsRule("corp1.local", listOf(DnsNameserver(Ipv4.parse("10.50.0.53"), 53), DnsNameserver(Ipv4.parse("10.50.0.54"), 5353)), "Office DNS"),
                DnsRule("lab", listOf(DnsNameserver(Ipv4.parse("192.168.10.53"), 53)), null),
            ),
            parsed.dns.rules,
        )
        assertEquals(listOf(DnsHost("nas", Ipv4.parse("10.77.0.4")), DnsHost("phone-1", Ipv4.parse("10.77.0.3"))), parsed.dns.hosts)
        assertTrue(parsed.dns.hasContent)
        assertFalse(parsed.dns.isEmpty)

        val bootstrap = AgentConfig.bootstrapWire(wire)
        assertFalse(bootstrap.contains("dns_domain") || bootstrap.contains("dns_rule") || bootstrap.contains("dns_host"))
        assertTrue(AgentConfig.parse(Pairs.parse(bootstrap)).dns.isEmpty)
    }

    @Test
    fun rejectsInvalidDnsFields() {
        for (bad in listOf(
            "dns_domain=a.internal\ndns_domain=b.internal\n",
            "dns_domain=internal\n", "dns_domain=-bad.internal\n", "dns_domain=bad_label.internal\n",
            "dns_host=nas 10.77.0.4\n",
            "dns_domain=warren.internal\ndns_host=nas 192.168.1.5\n",
            "dns_domain=warren.internal\ndns_host=hub 10.77.0.1\n",
            "dns_domain=warren.internal\ndns_host=nas 10.77.0.4\ndns_host=NAS 10.77.0.5\n",
            "dns_domain=warren.internal\ndns_host=a.b 10.77.0.4\n",
            "dns_domain=warren.internal\ndns_host=-nas 10.77.0.4\n",
            "dns_domain=warren.internal\ndns_rule=warren.internal 10.50.0.53\n",
            "dns_domain=warren.internal\ndns_rule=sub.warren.internal 10.50.0.53\n",
            "dns_domain=warren.internal\ndns_rule=a.b.warren.internal 10.50.0.53\n",
            "dns_rule=corp.local 10.50.0.53\ndns_rule=CORP.LOCAL. 10.60.0.53\n",
            "dns_rule=corp.local 10.77.0.1\n",
            "dns_rule=corp.local 10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5\n",
            "dns_rule=corp.local 10.0.0.1,10.0.0.1:53\n",
            "dns_rule=corp.local 0.0.0.1\n", "dns_rule=corp.local 127.0.0.53\n",
            "dns_rule=corp.local 169.254.1.1\n", "dns_rule=corp.local 224.0.0.251\n", "dns_rule=corp.local 240.0.0.1\n",
            "dns_rule=corp.local 10.50.0.53:0\n", "dns_rule=corp.local 10.50.0.53:053\n", "dns_rule=corp.local 10.50.0.53:65536\n",
            "dns_rule=corp.local 10.50.0.53 ${"x".repeat(65)}\n",
            "dns_rule=corp.local 10.50.0.53 bad\tlabel\n",
            "dns_rule=corp.local 10.50.0.53 \tOffice\n",
        )) {
            assertThrows("Expected rejection for:\n$bad", IllegalArgumentException::class.java) { parseTestConfig(bad) }
        }
        assertThrows(IllegalArgumentException::class.java) { DnsRule.parse("corp.local 10.50.0.53 Office\t") }
        assertEquals("notwarren.internal", parseTestConfig("dns_domain=warren.internal\ndns_rule=notwarren.internal 10.50.0.53\n").dns.rules.single().domain)
    }

    @Test
    fun parsesExitNodesAndExitDnsAndStripsFromBootstrap() {
        val wire = BASE_CONFIG_WIRE +
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
            "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n" +
            "e2ee_peer=${base64Key(9)} - 10.77.0.9/32 15\n" +
            "e2ee_exit=10.77.0.10 Home Exit\n" +
            "e2ee_exit=10.77.0.9\n" +
            "exit_dns=8.8.8.8,1.1.1.1\n"
        val parsed = AgentConfig.parse(Pairs.parse(wire))
        // Sorted deterministically by overlay IP.
        assertEquals(
            listOf(ExitNode("10.77.0.9", ""), ExitNode("10.77.0.10", "Home Exit")),
            parsed.exitNodes,
        )
        assertEquals(parsed.exitNodes, requireNotNull(parsed.relay).exitNodes)
        assertEquals(listOf("8.8.8.8", "1.1.1.1"), parsed.exitDns)

        val bootstrap = AgentConfig.bootstrapWire(wire)
        assertFalse(bootstrap.contains("e2ee_exit") || bootstrap.contains("exit_dns"))
        val parsedBootstrap = AgentConfig.parse(Pairs.parse(bootstrap))
        assertTrue(parsedBootstrap.exitNodes.isEmpty() && parsedBootstrap.exitDns.isEmpty())
    }

    @Test
    fun rejectsInvalidExitNodesAndExitDnsFields() {
        val base = BASE_CONFIG_WIRE +
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
            "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n"

        // Dangling e2ee_exit without relay credentials.
        assertThrows(NoSuchElementException::class.java) { parseTestConfig("e2ee_exit=10.77.0.10 Home\n") }

        for (badExit in listOf(
            "e2ee_exit=10.77.0.11 Unknown Peer\n",
            "e2ee_exit=not-an-ip Home\n",
            "e2ee_exit=10.77.0.10 ${"a".repeat(65)}\n",
            "e2ee_exit=10.77.0.10 bad\tlabel\n",
            "e2ee_exit=10.77.0.10 First\ne2ee_exit=10.77.0.10 Second\n",
        )) {
            assertThrows("Expected rejection for $badExit", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse(base + badExit))
            }
        }

        for (badDns in listOf(
            "exit_dns=\n",
            "exit_dns=1.1.1.1:53\n",
            "exit_dns=10.77.0.1\n",
            "exit_dns=127.0.0.1\n",
            "exit_dns=0.0.0.1\n",
            "exit_dns=169.254.1.1\n",
            "exit_dns=224.0.0.1\n",
            "exit_dns=240.0.0.1\n",
            "exit_dns=1.1.1.1,1.1.1.1\n",
            "exit_dns=1.1.1.1,8.8.8.8,9.9.9.9,4.2.2.1,4.2.2.2\n",
            "exit_dns=1.1.1.1\nexit_dns=9.9.9.9\n",
        )) {
            assertThrows("Expected rejection for $badDns", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse(base + badDns))
            }
        }
    }

    @Test
    fun acceptsRoutableWanIpv4AndIpv6PeerEndpointsAndRejectsUnroutableOrMalformed() {
        val base = BASE_CONFIG_WIRE + "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n"

        // Accepted WAN IPv4 (including RFC 5737 TEST-NETs), WAN IPv6 (2000::/3), private IPv4, and "-".
        for (ep in listOf(
            "-",
            "192.168.1.3:52000",
            "10.0.0.5:51820",
            "172.16.4.2:51820",
            "1.1.1.1:51820",
            "100.63.255.254:51820",
            "100.128.0.1:51820",
            "192.0.2.1:51820",
            "198.51.100.10:51820",
            "203.0.113.42:51820",
            "[2000::1]:51820",
            "[2001:db8::1]:51820",
            "[2606:4700:4700::1111]:51820",
            "[3fff:ffff::1]:51820",
        )) {
            val wire = "${base}e2ee_peer=${base64Key(8)} $ep 10.77.0.7/32 10\n"
            val peer = requireNotNull(AgentConfig.parse(Pairs.parse(wire)).relay).peers.single()
            assertEquals(ep.takeUnless { it == "-" }, peer.direct?.toString())
        }

        // Rejected: loopback, CGNAT, unspecified, link-local, multicast, reserved, IPv6 non-2000::/3, port 0, unbracketed IPv6, hostnames.
        for (bad in listOf(
            "0.0.0.0:51820",
            "0.1.2.3:51820",
            "100.64.0.1:51820",
            "100.127.255.254:51820",
            "127.0.0.1:51820",
            "169.254.1.1:51820",
            "224.0.0.1:51820",
            "240.0.0.1:51820",
            "255.255.255.255:51820",
            "[::]:51820",
            "[::1]:51820",
            "[fe80::1]:51820",
            "[fc00::1]:51820",
            "[fd00::1]:51820",
            "[ff02::1]:51820",
            "[::ffff:203.0.113.1]:51820",
            "[1fff::1]:51820",
            "[4000::1]:51820",
            "[2001::db8::1]:51820",
            "[2001:::1]:51820",
            "2001:db8::1:51820",
            "203.0.113.1:0",
            "203.0.113.1:65536",
            "[2001:db8::1]:0",
            "peer.example:51820",
        )) {
            assertThrows("Expected rejection for $bad", IllegalArgumentException::class.java) {
                AgentConfig.parse(Pairs.parse("${base}e2ee_peer=${base64Key(8)} $bad 10.77.0.7/32 10\n"))
            }
        }
    }
}
