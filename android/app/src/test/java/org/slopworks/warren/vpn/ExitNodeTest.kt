package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.ExitNode
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.base64Key
import org.slopworks.warren.parseTestConfig
import java.net.InetAddress

class ExitNodeTest {
    @Test
    fun subtractCidrsComputesExactDisjointComplementForIpv4Default() {
        val lan = Prefix.parse("192.168.1.42/24")
        val routes = subtractCidrs(Prefix.IPV4_DEFAULT, listOf(lan))

        assertEquals(24, routes.size)
        // Verify disjointness and exact IPv4 address-space coverage (2^32 - 256).
        for (i in routes.indices) {
            assertTrue(routes[i].isCanonical())
            assertFalse(routes[i].overlaps(lan))
            for (j in i + 1 until routes.size) {
                assertFalse("${routes[i]} overlaps ${routes[j]}", routes[i].overlaps(routes[j]))
            }
        }
        val covered = routes.sumOf { 1L shl (32 - it.bits) }
        assertEquals((1L shl 32) - 256L, covered)

        assertFalse(routes.any { it.contains(Ipv4.parse("192.168.1.0")) })
        assertFalse(routes.any { it.contains(Ipv4.parse("192.168.1.255")) })
        assertTrue(routes.any { it.contains(Ipv4.parse("192.168.0.255")) })
        assertTrue(routes.any { it.contains(Ipv4.parse("192.168.2.0")) })
        assertTrue(routes.any { it.contains(Ipv4.parse("1.1.1.1")) })

        // Empty exclusions leave 0.0.0.0/0 untouched.
        assertEquals(listOf(Prefix.IPV4_DEFAULT), subtractCidrs(Prefix.IPV4_DEFAULT, emptyList()))

        // Duplicate and overlapping exclusions produce the same exact partition.
        val dup = subtractCidrs(
            Prefix.IPV4_DEFAULT,
            listOf(Prefix.parse("192.168.1.10/24"), Prefix.parse("192.168.1.128/25"), Prefix.parse("192.168.1.1/24")),
        )
        assertEquals(routes, dup)
    }

    @Test
    fun exitIpv4RoutesPreservesOverlayAndExternalRoutesEvenWhenUnderlayOverlaps() {
        val overlay = listOf(Prefix.parse("10.77.0.0/16"))

        // Exit off -> empty.
        assertEquals(emptyList<Prefix>(), exitIpv4Routes(false, false, listOf(Prefix.parse("192.168.1.2/24")), overlay))

        // Allow LAN off -> single 0.0.0.0/0.
        assertEquals(
            listOf(Prefix.IPV4_DEFAULT),
            exitIpv4Routes(true, false, listOf(Prefix.parse("192.168.1.2/24")), overlay),
        )

        // Allow LAN on cellular (no underlay LAN) -> single 0.0.0.0/0.
        assertEquals(listOf(Prefix.IPV4_DEFAULT), exitIpv4Routes(true, true, emptyList(), overlay))

        // Underlay is 10.0.0.0/8 overlapping overlay 10.77.0.0/16: overlay stays inside VPN, other 10.x LAN stays direct.
        val routesWideLan = exitIpv4Routes(true, true, listOf(Prefix.parse("10.0.0.5/8")), overlay)
        assertTrue(routesWideLan.any { it.contains(Ipv4.parse("10.77.0.1")) })
        assertTrue(routesWideLan.any { it.contains(Ipv4.parse("10.77.0.10")) })
        assertFalse(routesWideLan.any { it.contains(Ipv4.parse("10.0.0.1")) })
        assertTrue(routesWideLan.any { it.contains(Ipv4.parse("8.8.8.8")) })

        // Underlay is narrower than overlay (10.77.1.0/24 inside 10.77.0.0/16): overlay stays 100% protected.
        val routesNarrowLan = exitIpv4Routes(true, true, listOf(Prefix.parse("10.77.1.5/24")), overlay)
        assertEquals(listOf(Prefix.IPV4_DEFAULT), routesNarrowLan)
    }

    @Test
    fun resolveExitNodeHandlesOffActiveAndUnavailableStates() {
        val exits = listOf(ExitNode("10.77.0.10", "Home Exit"), ExitNode("10.77.0.11", ""))
        assertEquals(ExitNodeState.Off, resolveExitNode("", exits))
        assertEquals(ExitNodeState.Off, resolveExitNode("   ", exits))
        assertEquals(ExitNodeState.Active(exits[0]), resolveExitNode("10.77.0.10", exits))
        assertEquals(ExitNodeState.Active(exits[1]), resolveExitNode("10.77.0.11", exits))
        assertEquals(ExitNodeState.Unavailable("10.77.0.99"), resolveExitNode("10.77.0.99", exits))
        assertEquals(ExitNodeState.Unavailable("10.77.0.10"), resolveExitNode("10.77.0.10", emptyList()))
    }

    @Test
    fun directUapiAddsDefaultRouteOnlyToSelectedActiveExitPeer() {
        val cfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.10/32,10.20.0.0/16 15\n" +
                "e2ee_peer=${base64Key(9)} - 10.77.0.11/32 15\n" +
                "e2ee_exit=10.77.0.10 Home\ne2ee_exit=10.77.0.11 Office\n",
        )
        val emptyLan = "private_key=${"f".repeat(64)}\nreplace_peers=true\n"
        val subnets = setOf(Prefix.parse("10.20.0.0/16"))

        val offUapi = directUapi(emptyLan, emptyList(), cfg.relay, subnets, exitGatewayIp = null)
        assertFalse(offUapi.contains("allowed_ip=0.0.0.0/0"))

        val exitUapi = directUapi(emptyLan, emptyList(), cfg.relay, subnets, exitGatewayIp = "10.77.0.11")
        assertEquals(1, Regex("allowed_ip=0\\.0\\.0\\.0/0").findAll(exitUapi).count())
        val peerSections = exitUapi.split("public_key=").drop(1)
        assertEquals(2, peerSections.size)
        assertFalse(peerSections[0].contains("allowed_ip=0.0.0.0/0"))
        assertTrue(peerSections[0].contains("allowed_ip=10.20.0.0/16"))
        assertTrue(peerSections[1].contains("allowed_ip=10.77.0.11/32"))
        assertTrue(peerSections[1].contains("allowed_ip=0.0.0.0/0"))
    }

    @Test
    fun tunRouteConfigStabilityAvoidsUnnecessarySwapsAndSeedsColdReconnect() {
        val cfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n" +
                "e2ee_peer=${base64Key(9)} - 10.77.0.11/32 15\n" +
                "e2ee_exit=10.77.0.10 Home\ne2ee_exit=10.77.0.11 Office\n",
        )
        val wifiLan = listOf(Prefix.parse("192.168.1.20/24"))

        // Switching exit node A -> B or Active -> Unavailable keeps identical TunRouteConfig (zero TUN swap churn).
        val exitOnWifi = cfg.desiredTunConfig(true, false, exitSelected = true, exitAllowLan = false, underlayLan = wifiLan)
        val exitOnWifiSame = cfg.desiredTunConfig(true, false, exitSelected = true, exitAllowLan = false, underlayLan = wifiLan)
        assertEquals(exitOnWifi, exitOnWifiSame)
        assertTrue(exitOnWifi.ipv6Blackhole)
        assertTrue(exitOnWifi.osDns.enabled)
        assertEquals(listOf(Prefix.IPV4_DEFAULT), exitOnWifi.exitRoutes)

        // Toggling allowLan on cellular (empty underlayLan) produces identical TunRouteConfig.
        val cellNoLan = cfg.desiredTunConfig(true, false, exitSelected = true, exitAllowLan = false, underlayLan = emptyList())
        val cellAllowLan = cfg.desiredTunConfig(true, false, exitSelected = true, exitAllowLan = true, underlayLan = emptyList())
        assertEquals(cellNoLan, cellAllowLan)

        // Toggling allowLan on Wi-Fi changes TunRouteConfig.
        val exitAllowLanWifi = cfg.desiredTunConfig(true, false, exitSelected = true, exitAllowLan = true, underlayLan = wifiLan)
        assertNotEquals(exitOnWifi, exitAllowLanWifi)
        assertEquals(24, exitAllowLanWifi.exitRoutes.size)

        // Cold WarmInterfaceCache still seeds full-tunnel + IPv6 blackhole + OS DNS when exit is selected.
        val cache = WarmInterfaceCache()
        val bootstrap = Profile(
            "https://hub.example",
            "a".repeat(64),
            AgentConfig.parse(Pairs.parse(AgentConfig.bootstrapWire(cfg.wire))),
        )
        val coldSeed = cache.seed(bootstrap, wifiLan, acceptExternalRoutes = true, acceptDns = false, exitSelected = true, exitAllowLan = false)
        assertTrue(coldSeed.ipv6Blackhole)
        assertEquals(OsDnsConfig(enabled = true, searchDomain = null), coldSeed.osDns)
        assertEquals(listOf(Prefix.IPV4_DEFAULT), coldSeed.exitRoutes)
    }

    @Test
    fun nativeDnsConfigInExitModeLocksDnsEvenWhenAcceptDnsIsFalse() {
        val cfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n" +
                "e2ee_exit=10.77.0.10 Home\n" +
                "dns_domain=warren.internal\ndns_host=nas 10.77.0.4\n",
        )
        val underlay = listOf(InetAddress.getByName("1.1.1.1"))

        // acceptDns=false + exitMode=true: OS DNS is enabled (no search domain), native DNS uses default exit servers with zero underlay/private zones.
        assertEquals(OsDnsConfig(enabled = true, searchDomain = null), cfg.desiredOsDns(acceptDns = false, exitSelected = true))
        val wireOptOut = cfg.nativeDnsConfig(acceptDns = false, underlayDns = underlay, exitMode = true, exitAvailable = true)
        assertTrue(wireOptOut.contains("enabled=1\n"))
        assertTrue(wireOptOut.contains("hub_cidr=10.77.0.0/16\n"))
        assertTrue(wireOptOut.contains("exit_mode=1\n"))
        assertTrue(wireOptOut.contains("exit_available=1\n"))
        assertTrue(wireOptOut.contains("exit_servers=1.1.1.1,9.9.9.9\n"))
        assertFalse(wireOptOut.contains("domain="))
        assertFalse(wireOptOut.contains("host="))
        assertFalse(wireOptOut.contains("underlay="))

        // acceptDns=true + custom exit_dns + exitAvailable=false -> keeps private domain and sets exit_available=0.
        val customCfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n" +
                "e2ee_exit=10.77.0.10 Home\n" +
                "exit_dns=8.8.8.8,9.9.9.9\n" +
                "dns_domain=warren.internal\ndns_host=nas 10.77.0.4\n",
        )
        assertEquals(OsDnsConfig(enabled = true, searchDomain = "warren.internal"), customCfg.desiredOsDns(acceptDns = true, exitSelected = true))
        val wireUnavailable = customCfg.nativeDnsConfig(acceptDns = true, underlayDns = underlay, exitMode = true, exitAvailable = false)
        assertTrue(wireUnavailable.contains("domain=warren.internal\n"))
        assertTrue(wireUnavailable.contains("host=nas 10.77.0.4\n"))
        assertTrue(wireUnavailable.contains("exit_mode=1\n"))
        assertTrue(wireUnavailable.contains("exit_available=0\n"))
        assertTrue(wireUnavailable.contains("exit_servers=8.8.8.8,9.9.9.9\n"))
        assertFalse(wireUnavailable.contains("underlay="))
    }

    @Test
    fun recoveryMarksNativeExitDnsUnavailableAndRestoresOnReconnect() {
        val cfg = parseTestConfig(
            "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n" +
                "e2ee_peer=${base64Key(8)} - 10.77.0.10/32 15\n" +
                "e2ee_exit=10.77.0.10 Home\n" +
                "exit_dns=8.8.8.8,9.9.9.9\n" +
                "dns_domain=warren.internal\ndns_host=nas 10.77.0.4\n",
        )
        val underlay = listOf(InetAddress.getByName("1.1.1.1"))
        val events = mutableListOf<String>()
        val dnsCalls = mutableListOf<String>()
        val exitCalls = mutableListOf<Pair<String, Boolean>>()
        val controller = NativeExitDnsController(
            setDns = { wire ->
                dnsCalls += wire
                events += "dns"
                true
            },
            setExit = { gw, selected ->
                exitCalls += gw to selected
                events += "exit:$gw:$selected"
                true
            },
        )

        // Connected with active exit node -> exit_mode=1, exit_available=1.
        val connectedState = resolveNativeExitState("10.77.0.10", cfg, hasLiveLanLease = true)
        assertEquals(NativeExitState(selected = true, gatewayIp = "10.77.0.10"), connectedState)
        assertTrue(connectedState.available)
        controller.applyExit(connectedState.gatewayIp.orEmpty(), connectedState.selected)
        controller.applyDns(
            cfg.nativeDnsConfig(
                acceptDns = true,
                underlayDns = underlay,
                exitMode = connectedState.selected,
                exitAvailable = connectedState.available,
            ),
        )
        assertEquals(1, dnsCalls.size)
        assertTrue(dnsCalls.last().contains("exit_mode=1\n"))
        assertTrue(dnsCalls.last().contains("exit_available=1\n"))

        // Entering recovery clears LAN peers and marks native DNS exit_available=0 before tearing down LAN/exit.
        events.clear()
        val recoveringState = resolveNativeExitState("10.77.0.10", cfg, hasLiveLanLease = false)
        assertEquals(NativeExitState(selected = true, gatewayIp = null), recoveringState)
        assertFalse(recoveringState.available)
        controller.resetToRecovering(
            exitSelected = recoveringState.selected,
            recoveringDnsWire = {
                cfg.nativeDnsConfig(
                    acceptDns = true,
                    underlayDns = underlay,
                    exitMode = true,
                    exitAvailable = false,
                )
            },
            clearLan = { events += "clearLan" },
        )
        assertEquals(listOf("dns", "clearLan", "exit::true"), events)
        assertEquals(2, dnsCalls.size)
        assertTrue(dnsCalls.last().contains("exit_mode=1\n"))
        assertTrue(dnsCalls.last().contains("exit_available=0\n"))
        assertEquals("" to true, exitCalls.last())

        // Duplicate recovery reset or underlay DNS tick during recovery keeps exit_available=0 without extra native DNS calls.
        controller.applyDns(
            cfg.nativeDnsConfig(
                acceptDns = true,
                underlayDns = listOf(InetAddress.getByName("9.9.9.9")),
                exitMode = recoveringState.selected,
                exitAvailable = recoveringState.available,
            ),
        )
        assertEquals(2, dnsCalls.size)

        // Recovery succeeds -> peers & exit gateway return and applyDns restores exit_available=1.
        val recoveredState = resolveNativeExitState("10.77.0.10", cfg, hasLiveLanLease = true)
        assertTrue(recoveredState.available)
        controller.applyExit(recoveredState.gatewayIp.orEmpty(), recoveredState.selected)
        controller.applyDns(
            cfg.nativeDnsConfig(
                acceptDns = true,
                underlayDns = underlay,
                exitMode = recoveredState.selected,
                exitAvailable = recoveredState.available,
            ),
        )
        assertEquals(3, dnsCalls.size)
        assertTrue(dnsCalls.last().contains("exit_mode=1\n"))
        assertTrue(dnsCalls.last().contains("exit_available=1\n"))
        assertEquals("10.77.0.10" to true, exitCalls.last())

        // Recovery with exit disabled does not push exit DNS config.
        val offState = resolveNativeExitState("", cfg, hasLiveLanLease = false)
        assertEquals(NativeExitState(selected = false, gatewayIp = null), offState)
        var builtRecoveringWire = false
        events.clear()
        controller.resetToRecovering(
            exitSelected = false,
            recoveringDnsWire = {
                builtRecoveringWire = true
                ""
            },
            clearLan = { events += "clearLan" },
        )
        assertFalse(builtRecoveringWire)
        assertEquals(listOf("clearLan", "exit::false"), events)
        assertEquals(3, dnsCalls.size)
    }
}
