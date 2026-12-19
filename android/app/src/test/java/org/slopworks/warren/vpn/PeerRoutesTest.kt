package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Prefix

class PeerRoutesTest {
    @Test
    fun keepsAuthorizedRowsAndIdentitiesFromLanToCellular() {
        val lan = config(lanPeer + display + nas + remote + ssh)
        val wifi = PeerRoutes(lan, lan.eligibleLan(wifiSubnet))
        assertTrue(wifi.paths(emptySet(), wifi = true).none(PeerPath::direct))
        val proof = setOf("10.77.0.4", "10.77.0.6")
        val onWifi = wifi.paths(proof, wifi = true)
        assertEquals(listOf("NAS = Home", "Remote laptop", "SSH host"), onWifi.map(PeerPath::name))
        assertEquals(listOf("10.77.0.4", "10.77.0.5", "10.77.0.6"), onWifi.map(PeerPath::address))
        assertEquals(listOf("10.77.0.4"), onWifi.filter(PeerPath::direct).map(PeerPath::address))
        assertTrue(onWifi.first().wifi)
        assertTrue(wifi.paths(emptySet(), wifi = true).none(PeerPath::direct))

        val cellular = config(display + nas + remote + ssh)
        val onCellular = PeerRoutes(cellular, cellular.eligibleLan(emptyList())).paths(proof, wifi = false)
        assertEquals(onWifi.map { it.copy(direct = false, wifi = false) }, onCellular)
    }

    @Test
    fun replacesRowsAfterAclEditsAndRejectsObsoleteProof() {
        // The NAS is now port-scoped, and the SSH host lost all access.
        val changed = config(display + nas + remote)
        val proof = setOf("10.77.0.4", "10.77.0.6")
        val routes = PeerRoutes(changed, changed.eligibleLan(wifiSubnet)).paths(proof, wifi = true)
        assertEquals(listOf("10.77.0.4", "10.77.0.5"), routes.map(PeerPath::address))
        assertTrue(routes.none(PeerPath::direct))

        val empty = config(display + lanPeer)
        assertTrue(PeerRoutes(empty, empty.eligibleLan(wifiSubnet)).paths(proof, wifi = true).isEmpty())
    }

    @Test
    fun keepsEncryptionStatusAcrossTransportChanges() {
        val cfg = config(display + nas + remote + "relay_port=51821\nrelay_secret=" + "ab".repeat(32) + "\n" +
            lanPeer.replace("lan_peer_v2", "e2ee_peer") + "hub_ip=10.77.0.5\n")
        val routes = PeerRoutes(cfg, emptyList())
        val relayed = routes.paths(emptySet(), wifi = true)
        assertTrue(relayed.first().encrypted && !relayed.first().direct)
        assertFalse(relayed.last().encrypted)
        val direct = routes.paths(setOf("10.77.0.4"), wifi = true).first()
        assertTrue(direct.encrypted && direct.direct)
    }

    @Test
    fun olderServerUsesOnlyCurrentlyEligibleLanCandidates() {
        val old = config(lanPeer)
        val proof = setOf("10.77.0.4")
        val wifi = PeerRoutes(old, old.eligibleLan(wifiSubnet))
        val peer = wifi.paths(emptySet(), wifi = true).single()
        assertEquals("10.77.0.4", peer.address)
        assertEquals(null, peer.name)
        assertFalse(peer.direct)
        assertTrue(wifi.paths(proof, wifi = true).single().direct)
        assertTrue(PeerRoutes(old, old.eligibleLan(emptyList())).paths(proof, wifi = false).isEmpty())
    }

    @Test
    fun validatesDisplayRowsWithoutInstallingLanRoutes() {
        val unnamed = config(display + "route_peer=$nasId 10.77.0.4\n")
        assertTrue(unnamed.lan.isEmpty())
        assertEquals(null, unnamed.routePeers?.single()?.name)
        for (malformed in listOf(nas, display + nas + nas, display + nas.replace("10.77.0.4", "10.77.0.1"),
            display + nas.replace("10.77.0.4", "1.1.1.1"), display + nas.repeat(257))) {
            assertThrows(IllegalArgumentException::class.java) { config(malformed) }
        }
    }

    @Test
    fun resolvesExternalRoutesForOptOutLocalConflictsMultiGatewayAndOsRebuild() {
        val gw2Key = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        val cfg = config(
            display + nas + remote +
                "relay_port=51821\n" +
                "relay_secret=" + "ab".repeat(32) + "\n" +
                "e2ee_peer=CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg= 192.168.0.3:9999 10.77.0.4/32,192.168.0.0/24,10.20.0.0/16 15\n" +
                "e2ee_peer=$gw2Key - 10.77.0.5/32,172.20.0.0/16 15\n" +
                "e2ee_route=10.77.0.4 192.168.0.0/24 Home Wi-Fi\n" +
                "e2ee_route=10.77.0.4 10.20.0.0/16 Lab\n" +
                "e2ee_route=10.77.0.5 172.20.0.0/16 Office\n",
        )

        // When opted in on Wi-Fi 192.168.0.2/24: 192.168.0.0/24 conflicts locally, other two are active.
        val resolvedWifi = cfg.resolveExternalRoutes(acceptExternalRoutes = true, underlayLan = wifiSubnet)
        assertEquals(
            listOf(
                ExternalRouteStatus.LOCAL_CONFLICT,
                ExternalRouteStatus.ACTIVE,
                ExternalRouteStatus.ACTIVE,
            ),
            resolvedWifi.map { it.status },
        )
        val activeWifi = resolvedWifi.activeSubnets()
        assertEquals(setOf(Prefix.parse("10.20.0.0/16"), Prefix.parse("172.20.0.0/16")), activeWifi)
        assertTrue(needsOsRouteRebuild(emptySet(), activeWifi))
        assertFalse(needsOsRouteRebuild(activeWifi, activeWifi))

        // Direct UAPI includes only ACTIVE subnets and never conflicting subnets.
        val uapiWifi = directUapi("private_key=${"f".repeat(64)}\nreplace_peers=true\n", emptyList(), cfg.relay, activeWifi)
        assertTrue(uapiWifi.contains("allowed_ip=10.77.0.4/32\n"))
        assertTrue(uapiWifi.contains("allowed_ip=10.20.0.0/16\n"))
        assertTrue(uapiWifi.contains("allowed_ip=172.20.0.0/16\n"))
        assertFalse(uapiWifi.contains("allowed_ip=192.168.0.0/24\n"))

        // Published external route paths resolve gateway names and live proof paths.
        val routes = PeerRoutes(cfg, emptyList(), cfg.routePeers, resolvedWifi)
        val published = routes.externalPaths(proven = setOf("10.77.0.4"), wifi = true)
        assertEquals(3, published.size)
        assertEquals("NAS = Home", published[0].gatewayName)
        assertEquals("Home Wi-Fi", published[0].label)
        assertEquals(ExternalRouteStatus.LOCAL_CONFLICT, published[0].status)
        assertTrue(published[0].direct && published[0].wifi)
        assertEquals("Lab", published[1].label)
        assertEquals(ExternalRouteStatus.ACTIVE, published[1].status)
        assertTrue(published[1].direct && published[1].wifi)
        assertEquals("Remote laptop", published[2].gatewayName)
        assertEquals("Office", published[2].label)
        assertEquals(ExternalRouteStatus.ACTIVE, published[2].status)
        assertFalse(published[2].direct)

        // When opted out locally: all routes are OPTED_OUT, active set is empty, rebuild triggers, UAPI omits all subnets.
        val resolvedOptOut = cfg.resolveExternalRoutes(acceptExternalRoutes = false, underlayLan = wifiSubnet)
        assertTrue(resolvedOptOut.all { it.status == ExternalRouteStatus.OPTED_OUT })
        assertTrue(resolvedOptOut.activeSubnets().isEmpty())
        assertTrue(needsOsRouteRebuild(activeWifi, resolvedOptOut.activeSubnets()))
        val uapiOptOut = directUapi("private_key=${"f".repeat(64)}\nreplace_peers=true\n", emptyList(), cfg.relay, emptySet())
        assertTrue(uapiOptOut.contains("allowed_ip=10.77.0.4/32\n"))
        assertTrue(uapiOptOut.contains("allowed_ip=10.77.0.5/32\n"))
        assertFalse(uapiOptOut.contains("allowed_ip=192.168.0.0/24"))
        assertFalse(uapiOptOut.contains("allowed_ip=10.20.0.0/16"))
        assertFalse(uapiOptOut.contains("allowed_ip=172.20.0.0/16"))

        // On cellular (empty underlay LAN), 192.168.0.0/24 no longer conflicts and triggers an OS route rebuild.
        val resolvedCellular = cfg.resolveExternalRoutes(acceptExternalRoutes = true, underlayLan = emptyList())
        assertTrue(resolvedCellular.all { it.status == ExternalRouteStatus.ACTIVE })
        assertTrue(needsOsRouteRebuild(activeWifi, resolvedCellular.activeSubnets()))
    }

    private fun config(extra: String): AgentConfig = AgentConfig.parse(Pairs.parse(
        "version=42\ndevice_id=3\nname=Android\naddress=10.77.0.3/16\ncontrol=10.77.0.1:7180\n" +
            "peer=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= hub.example:51820 10.77.0.0/16 25\n" + extra,
    ))

    private companion object {
        val wifiSubnet = listOf(Prefix.parse("192.168.0.2/24"))
        const val lanPeer = "lan_peer_v2=CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg= 192.168.0.3:9999 10.77.0.4/32 15\n"
        const val display = "route_peers=1\n"
        const val nasId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        const val nas = "route_peer=$nasId 10.77.0.4 NAS = Home\n"
        const val remote = "route_peer=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 10.77.0.5 Remote laptop\n"
        const val ssh = "route_peer=cccccccccccccccccccccccccccccccc 10.77.0.6 SSH host\n"
    }
}
