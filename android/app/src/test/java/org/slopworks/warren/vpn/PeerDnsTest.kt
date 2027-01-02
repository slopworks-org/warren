package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.base64Key
import org.slopworks.warren.parseTestConfig
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

class PeerDnsTest {
    @Test
    fun resolvesDnsStateOptOutAndOsRebuildTransitions() {
        val cfg = parseTestConfig(
            "route_peers=2\nroute_revision=${"a".repeat(64)}\nroute_next=end\n" +
                "route_peer=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10.77.0.4 NAS\n" +
                "route_peer=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 10.77.0.5 Laptop\n" +
                "dns_domain=warren.internal\ndns_rule=corp.local 10.50.0.53,10.50.0.54:5353 Office\n" +
                "dns_host=nas 10.77.0.4\ndns_host=phone 10.77.0.3\n",
        )

        val desiredOn = cfg.desiredOsDns(acceptDns = true)
        assertEquals(OsDnsConfig(enabled = true, searchDomain = "warren.internal"), desiredOn)
        assertNotEquals(OsDnsConfig(), desiredOn)

        val updatedHostsOnly = parseTestConfig(
            "dns_domain=warren.internal\ndns_rule=corp.local 10.50.0.53\ndns_rule=lab.local 10.60.0.53\n" +
                "dns_host=nas 10.77.0.4\ndns_host=laptop 10.77.0.5\n",
        )
        assertEquals(desiredOn, updatedHostsOnly.desiredOsDns(acceptDns = true))
        assertNotEquals(desiredOn, parseTestConfig("dns_domain=mesh.internal\ndns_host=nas 10.77.0.4\n").desiredOsDns(acceptDns = true))

        val desiredOff = cfg.desiredOsDns(acceptDns = false)
        assertEquals(OsDnsConfig(enabled = false, searchDomain = null), desiredOff)
        assertNotEquals(desiredOn, desiredOff)

        val activeDns = cfg.resolveDns(acceptDns = true)
        assertTrue(activeDns.active)
        assertEquals("warren.internal", activeDns.domain)
        assertEquals(DnsRulePath("corp.local", listOf("10.50.0.53", "10.50.0.54:5353"), "Office", DnsRuleStatus.ACTIVE), activeDns.rules.single())

        val activePeers = PeerRoutes(cfg, cfg.routePage!!.peers, emptyList(), activeDns).paths(emptySet(), wifi = false)
        assertEquals("nas.warren.internal", activePeers[0].hostname)
        assertNull(activePeers[1].hostname)

        val optedOutDns = cfg.resolveDns(acceptDns = false)
        assertFalse(optedOutDns.active)
        assertEquals(DnsRuleStatus.OPTED_OUT, optedOutDns.rules.single().status)
        assertTrue(optedOutDns.hostnamesByIp.isEmpty())
        assertNull(PeerRoutes(cfg, cfg.routePage.peers, emptyList(), optedOutDns).paths(emptySet(), wifi = false)[0].hostname)
    }

    @Test
    fun generatesNativeSetDnsWirePayloadWithExternalCidrsAndScopedLinkLocalIpv6() {
        val cfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.7/32,10.50.0.0/24 10\n" +
                "dns_domain=warren.internal\ndns_rule=corp.local 10.50.0.53,10.50.0.54:5353 Office\ndns_host=nas 10.77.0.4\n",
        )
        val linkLocalV6 = InetAddress.getByName("fe80::1")
        val underlay = listOf("127.0.0.1", "1.1.1.1", "2001:4860:4860::8888", "fe80::1", "0.0.0.0").map(InetAddress::getByName)
        assertEquals(
            "enabled=1\nvirtual_ip=10.77.0.1\nhub_cidr=10.77.0.0/16\nexternal_cidr=10.50.0.0/24\n" +
                "domain=warren.internal\nhost=nas 10.77.0.4\nrule=corp.local 10.50.0.53,10.50.0.54:5353\n" +
                "underlay=1.1.1.1,2001:4860:4860:0:0:0:0:8888,fe80:0:0:0:0:0:0:1%wlan0\n",
            cfg.nativeDnsConfig(acceptDns = true, underlayDns = underlay, underlayInterfaceName = "wlan0"),
        )

        val withoutInterface = cfg.nativeDnsConfig(true, listOf(linkLocalV6, InetAddress.getByName("1.1.1.1")), null)
        assertTrue(withoutInterface.contains("underlay=1.1.1.1\n") && !withoutInterface.contains("fe80"))

        NetworkInterface.getNetworkInterfaces()?.toList()?.firstOrNull { !it.name.isNullOrEmpty() }?.let { nif ->
            val scopedAddr = Inet6Address.getByAddress(null, byteArrayOf(0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2), nif)
            assertEquals(listOf("fe80:0:0:0:0:0:0:2%${nif.name}"), formatUnderlayDns(listOf(scopedAddr), "fallback0"))
        }

        assertEquals("enabled=0\n", cfg.nativeDnsConfig(acceptDns = false, underlayDns = underlay))
        assertEquals("enabled=0\n", parseTestConfig().nativeDnsConfig(acceptDns = true, underlayDns = underlay))
    }
}
