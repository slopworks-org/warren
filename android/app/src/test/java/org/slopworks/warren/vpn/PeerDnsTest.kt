package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.Pairs
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface

class PeerDnsTest {
    @Test
    fun resolvesDnsStateOptOutAndOsRebuildTransitions() {
        val cfg = config(
            "route_peers=1\n" +
                "route_peer=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 10.77.0.4 NAS\n" +
                "route_peer=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 10.77.0.5 Laptop\n" +
                "dns_domain=warren.internal\n" +
                "dns_rule=corp.local 10.50.0.53,10.50.0.54:5353 Office\n" +
                "dns_host=nas 10.77.0.4\n" +
                "dns_host=phone 10.77.0.3\n",
        )

        // Bootstrap (no DNS) -> live DNS triggers an OS VPN DNS rebuild.
        val installedNone = OsDnsConfig()
        val desiredOn = cfg.desiredOsDns(acceptDns = true)
        assertEquals(OsDnsConfig(enabled = true, searchDomain = "warren.internal"), desiredOn)
        assertTrue(needsOsDnsRebuild(installedNone, desiredOn))

        // Host or rule additions with the same domain do NOT require an OS TUN rebuild.
        val updatedHostsOnly = config(
            "dns_domain=warren.internal\n" +
                "dns_rule=corp.local 10.50.0.53\n" +
                "dns_rule=lab.local 10.60.0.53\n" +
                "dns_host=nas 10.77.0.4\n" +
                "dns_host=laptop 10.77.0.5\n",
        )
        assertFalse(needsOsDnsRebuild(desiredOn, updatedHostsOnly.desiredOsDns(acceptDns = true)))

        // Changing dns_domain requires a search-domain OS rebuild.
        val renamedDomain = config("dns_domain=mesh.internal\ndns_host=nas 10.77.0.4\n")
        assertTrue(needsOsDnsRebuild(desiredOn, renamedDomain.desiredOsDns(acceptDns = true)))

        // Opting out locally disables OS VPN DNS and triggers a rebuild.
        val desiredOff = cfg.desiredOsDns(acceptDns = false)
        assertEquals(OsDnsConfig(enabled = false, searchDomain = null), desiredOff)
        assertTrue(needsOsDnsRebuild(desiredOn, desiredOff))

        // Resolved DNS snapshot populates hostnames on PeerPath only when active.
        val activeDns = cfg.resolveDns(acceptDns = true)
        assertTrue(activeDns.active)
        assertEquals("warren.internal", activeDns.domain)
        assertEquals(DnsRuleStatus.ACTIVE, activeDns.rules.single().status)
        assertEquals(listOf("10.50.0.53", "10.50.0.54:5353"), activeDns.rules.single().nameservers)
        assertEquals("Office", activeDns.rules.single().label)

        val activePeers = PeerRoutes(cfg, emptyList(), cfg.routePeers, emptyList(), activeDns).paths(emptySet(), wifi = false)
        assertEquals("nas.warren.internal", activePeers[0].hostname)
        assertNull(activePeers[1].hostname)

        val optedOutDns = cfg.resolveDns(acceptDns = false)
        assertFalse(optedOutDns.active)
        assertEquals(DnsRuleStatus.OPTED_OUT, optedOutDns.rules.single().status)
        assertTrue(optedOutDns.hostnamesByIp.isEmpty())
        val optedOutPeers = PeerRoutes(cfg, emptyList(), cfg.routePeers, emptyList(), optedOutDns).paths(emptySet(), wifi = false)
        assertNull(optedOutPeers[0].hostname)
    }

    @Test
    fun generatesNativeSetDnsWirePayloadWithExternalCidrsAndScopedLinkLocalIpv6() {
        val gwKey = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 8 })
        val cfg = config(
            "relay_port=51821\n" +
                "relay_secret=" + "ab".repeat(32) + "\n" +
                "e2ee_peer=$gwKey - 10.77.0.7/32,10.50.0.0/24 10\n" +
                "dns_domain=warren.internal\n" +
                "dns_rule=corp.local 10.50.0.53,10.50.0.54:5353 Office\n" +
                "dns_host=nas 10.77.0.4\n",
        )
        val linkLocalV6 = InetAddress.getByName("fe80::1")
        val underlay = listOf(
            InetAddress.getByName("127.0.0.1"),
            InetAddress.getByName("1.1.1.1"),
            InetAddress.getByName("2001:4860:4860::8888"),
            linkLocalV6,
            InetAddress.getByName("0.0.0.0"),
        )
        val enabledWire = cfg.nativeDnsConfig(
            acceptDns = true,
            underlayDns = underlay,
            underlayInterfaceName = "wlan0",
        )
        assertEquals(
            "enabled=1\n" +
                "virtual_ip=10.77.0.1\n" +
                "hub_cidr=10.77.0.0/16\n" +
                "external_cidr=10.50.0.0/24\n" +
                "domain=warren.internal\n" +
                "host=nas 10.77.0.4\n" +
                "rule=corp.local 10.50.0.53,10.50.0.54:5353\n" +
                "underlay=1.1.1.1,2001:4860:4860:0:0:0:0:8888,fe80:0:0:0:0:0:0:1%wlan0\n",
            enabledWire,
        )

        // Unscoped link-local IPv6 without an underlay interface name is omitted.
        val withoutInterface = cfg.nativeDnsConfig(
            acceptDns = true,
            underlayDns = listOf(linkLocalV6, InetAddress.getByName("1.1.1.1")),
            underlayInterfaceName = null,
        )
        assertTrue(withoutInterface.contains("underlay=1.1.1.1\n"))
        assertFalse(withoutInterface.contains("fe80"))

        // If the Inet6Address already carries a scopedInterface, preserve it over the fallback name.
        val nif = NetworkInterface.getNetworkInterfaces()?.toList()?.firstOrNull { !it.name.isNullOrEmpty() }
        if (nif != null) {
            val scopedAddr = Inet6Address.getByAddress(
                null,
                byteArrayOf(0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2),
                nif,
            )
            val formatted = formatUnderlayDns(listOf(scopedAddr), underlayInterfaceName = "fallback0")
            assertEquals(listOf("fe80:0:0:0:0:0:0:2%${nif.name}"), formatted)
        }

        assertEquals("enabled=0\n", cfg.nativeDnsConfig(acceptDns = false, underlayDns = underlay))
        assertEquals("enabled=0\n", config("").nativeDnsConfig(acceptDns = true, underlayDns = underlay))
    }

    private fun config(extra: String): AgentConfig = AgentConfig.parse(
        Pairs.parse(
            "version=42\ndevice_id=3\nname=Android\naddress=10.77.0.3/16\ncontrol=10.77.0.1:7180\n" +
                "peer=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= hub.example:51820 10.77.0.0/16 25\n" + extra,
        ),
    )
}
