package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.base64Key
import org.slopworks.warren.parseTestConfig

class PeerRoutesTest {
    @Test
    fun keepsAuthorizedRowsAndIdentitiesFromLanToCellular() {
        val lan = parseTestConfig(relayHeader + e2eeNasPeer + pagedHeader + nas + remote + ssh)
        val wifi = PeerRoutes(lan, lan.routePage!!.peers, underlayLan = wifiSubnet)
        assertTrue(wifi.paths(emptySet(), wifi = true).none(PeerPath::direct))
        val proof = setOf("10.77.0.4", "10.77.0.6")
        val onWifi = wifi.paths(proof, wifi = true)
        assertEquals(listOf("NAS = Home", "Remote laptop", "SSH host"), onWifi.map(PeerPath::name))
        assertEquals(listOf("10.77.0.4", "10.77.0.5", "10.77.0.6"), onWifi.map(PeerPath::address))
        assertEquals(listOf("10.77.0.4"), onWifi.filter(PeerPath::direct).map(PeerPath::address))
        assertTrue(onWifi.first().wifi)
        assertTrue(wifi.paths(emptySet(), wifi = true).none(PeerPath::direct))

        val cellular = parseTestConfig(relayHeader + e2eeNasPeer + pagedHeader + nas + remote + ssh)
        assertEquals(
            onWifi.map { it.copy(direct = false, wifi = false) },
            PeerRoutes(cellular, cellular.routePage!!.peers, underlayLan = emptyList()).paths(emptySet(), wifi = false),
        )
    }

    @Test
    fun replacesRowsAfterAclEditsAndRejectsObsoleteProof() {
        val changed = parseTestConfig(relayHeader + pagedHeader + nas + remote)
        val proof = setOf("10.77.0.4", "10.77.0.6")
        val routes = PeerRoutes(changed, changed.routePage!!.peers, underlayLan = wifiSubnet).paths(proof, wifi = true)
        assertEquals(listOf("10.77.0.4", "10.77.0.5"), routes.map(PeerPath::address))
        assertTrue(routes.none(PeerPath::direct))

        val empty = parseTestConfig(relayHeader + e2eeNasPeer + pagedHeader)
        assertTrue(PeerRoutes(empty, empty.routePage!!.peers, underlayLan = wifiSubnet).paths(proof, wifi = true).isEmpty())
    }

    @Test
    fun validatesDisplayRowsForPagedDirectory() {
        val unnamed = parseTestConfig(pagedHeader + "route_peer=$nasId 10.77.0.4\n")
        assertEquals(null, unnamed.routePage?.peers?.single()?.name)
        for (malformed in listOf(
            nas, pagedHeader + nas + nas, pagedHeader + nas.replace("10.77.0.4", "10.77.0.1"),
            pagedHeader + nas.replace("10.77.0.4", "1.1.1.1"), pagedHeader + nas.repeat(257),
        )) {
            assertThrows(IllegalArgumentException::class.java) { parseTestConfig(malformed) }
        }
    }

    @Test
    fun resolvesExternalRoutesForOptOutLocalConflictsMultiGatewayAndOsRebuild() {
        val cfg = parseTestConfig(
            pagedHeader + nas + remote + relayHeader +
                "e2ee_peer=${base64Key(8)} 192.168.0.3:9999 10.77.0.4/32,192.168.0.0/24,10.20.0.0/16 15\n" +
                "e2ee_peer=${base64Key(9)} - 10.77.0.5/32,172.20.0.0/16 15\n" +
                "e2ee_route=10.77.0.4 192.168.0.0/24 Home Wi-Fi\n" +
                "e2ee_route=10.77.0.4 10.20.0.0/16 Lab\ne2ee_route=10.77.0.5 172.20.0.0/16 Office\n",
        )

        val resolvedWifi = cfg.resolveExternalRoutes(acceptExternalRoutes = true, underlayLan = wifiSubnet)
        assertEquals(listOf(ExternalRouteStatus.LOCAL_CONFLICT, ExternalRouteStatus.ACTIVE, ExternalRouteStatus.ACTIVE), resolvedWifi.map { it.status })
        val activeWifi = resolvedWifi.activeSubnets()
        assertEquals(setOf(Prefix.parse("10.20.0.0/16"), Prefix.parse("172.20.0.0/16")), activeWifi)
        assertNotEquals(emptySet<Prefix>(), activeWifi)

        val emptyLan = "private_key=${"f".repeat(64)}\nreplace_peers=true\n"
        val uapiWifi = directUapi(emptyLan, cfg.relay, activeWifi)
        assertTrue(uapiWifi.contains("allowed_ip=10.77.0.4/32\n") && uapiWifi.contains("allowed_ip=10.20.0.0/16\n") && uapiWifi.contains("allowed_ip=172.20.0.0/16\n"))
        assertFalse(uapiWifi.contains("allowed_ip=192.168.0.0/24\n"))

        val published = PeerRoutes(cfg, cfg.routePage!!.peers, resolvedWifi).externalPaths(setOf("10.77.0.4"), wifi = true)
        assertEquals(3, published.size)
        assertEquals(Triple("NAS = Home", "Home Wi-Fi", ExternalRouteStatus.LOCAL_CONFLICT), Triple(published[0].gatewayName, published[0].label, published[0].status))
        assertTrue(published[0].direct && published[0].wifi && published[1].direct && published[1].wifi)
        assertEquals("Lab" to ExternalRouteStatus.ACTIVE, published[1].label to published[1].status)
        assertEquals(Triple("Remote laptop", "Office", ExternalRouteStatus.ACTIVE), Triple(published[2].gatewayName, published[2].label, published[2].status))
        assertFalse(published[2].direct)

        val resolvedOptOut = cfg.resolveExternalRoutes(acceptExternalRoutes = false, underlayLan = wifiSubnet)
        assertTrue(resolvedOptOut.all { it.status == ExternalRouteStatus.OPTED_OUT } && resolvedOptOut.activeSubnets().isEmpty())
        assertNotEquals(activeWifi, resolvedOptOut.activeSubnets())
        val uapiOptOut = directUapi(emptyLan, cfg.relay, emptySet())
        assertTrue(uapiOptOut.contains("allowed_ip=10.77.0.4/32\n") && uapiOptOut.contains("allowed_ip=10.77.0.5/32\n"))
        assertFalse(uapiOptOut.contains("192.168.0.0/24") || uapiOptOut.contains("10.20.0.0/16") || uapiOptOut.contains("172.20.0.0/16"))

        val resolvedCellular = cfg.resolveExternalRoutes(acceptExternalRoutes = true, underlayLan = emptyList())
        assertTrue(resolvedCellular.all { it.status == ExternalRouteStatus.ACTIVE })
        assertNotEquals(activeWifi, resolvedCellular.activeSubnets())
    }

    @Test
    fun setsWifiDirectOnlyForLocalLanPeersAndNotWanOrRoamedPeers() {
        val cfg = parseTestConfig(
            pagedHeader +
                "route_peer=11111111111111111111111111111111 10.77.0.4 Local LAN\n" +
                "route_peer=22222222222222222222222222222222 10.77.0.5 WAN IPv4\n" +
                "route_peer=33333333333333333333333333333333 10.77.0.6 WAN IPv6\n" +
                "route_peer=44444444444444444444444444444444 10.77.0.7 Roamed\n" +
                "route_peer=55555555555555555555555555555555 10.77.0.8 Other LAN\n" +
                relayHeader +
                "e2ee_peer=${base64Key(8)} 192.168.0.3:9999 10.77.0.4/32,10.20.0.0/16 15\n" +
                "e2ee_peer=${base64Key(9)} 203.0.113.10:51820 10.77.0.5/32,10.30.0.0/16 15\n" +
                "e2ee_peer=${base64Key(10)} [2001:db8::10]:51820 10.77.0.6/32 15\n" +
                "e2ee_peer=${base64Key(11)} - 10.77.0.7/32 15\n" +
                "e2ee_peer=${base64Key(12)} 10.99.0.5:51820 10.77.0.8/32 15\n",
        )
        val resolved = cfg.resolveExternalRoutes(acceptExternalRoutes = true, underlayLan = wifiSubnet)
        val routes = PeerRoutes(cfg, cfg.routePage!!.peers, resolved, underlayLan = wifiSubnet)
        val proven = setOf("10.77.0.4", "10.77.0.5", "10.77.0.6", "10.77.0.7", "10.77.0.8")
        val paths = routes.paths(proven, wifi = true).associateBy(PeerPath::address)

        // Same-LAN private IPv4 peer on Wi-Fi -> Direct over Wi-Fi.
        assertTrue(paths.getValue("10.77.0.4").let { it.direct && it.wifi })
        // WAN IPv4, WAN IPv6, roamed (-), and non-matching LAN private IPv4 on Wi-Fi -> Direct (not Wi-Fi).
        for (ip in listOf("10.77.0.5", "10.77.0.6", "10.77.0.7", "10.77.0.8")) {
            assertTrue("Expected direct=true, wifi=false for $ip", paths.getValue(ip).let { it.direct && !it.wifi })
        }

        val extPaths = routes.externalPaths(proven, wifi = true).associateBy(ExternalRoutePath::gatewayIp)
        assertTrue(extPaths.getValue("10.77.0.4").let { it.direct && it.wifi })
        assertTrue(extPaths.getValue("10.77.0.5").let { it.direct && !it.wifi })
    }

    @Test
    fun routePublicationDeduplicatesTicksAndResetsOnUpdateOrClear() {
        val cfg = parseTestConfig(relayHeader + e2eeNasPeer + pagedHeader + nas)
        val directory = cfg.routePage!!.peers
        val proven = mutableSetOf<String>()
        val published = mutableListOf<VpnStatus>()
        val publication = RoutePublication(
            wifi = true,
            proven = { proven },
            publish = published::add,
            underlayLan = wifiSubnet,
        )

        // Tick before update does nothing.
        publication.tick()
        assertTrue(published.isEmpty())

        // update() publishes once; repeated ticks with unchanged proven do not republish.
        publication.update(cfg, directory)
        assertEquals(1, published.size)
        assertFalse(published.last().peers!!.single().direct)

        repeat(3) { publication.tick() }
        assertEquals(1, published.size)

        // Mutating a caller-owned MutableSet in place is detected because lastPublishedProven is copied.
        proven.add("10.77.0.4")
        publication.tick()
        assertEquals(2, published.size)
        assertTrue(published.last().peers!!.single().direct)

        repeat(2) { publication.tick() }
        assertEquals(2, published.size)

        proven.remove("10.77.0.4")
        publication.tick()
        assertEquals(3, published.size)
        assertFalse(published.last().peers!!.single().direct)

        // Calling update() again resets dedupe even when proven is unchanged.
        publication.update(cfg, directory)
        assertEquals(4, published.size)
        publication.tick()
        assertEquals(4, published.size)

        // clear() drops the snapshot and resets dedupe; subsequent update() publishes immediately.
        publication.clear()
        publication.tick()
        assertEquals(4, published.size)

        publication.update(cfg, directory)
        assertEquals(5, published.size)
        publication.tick()
        assertEquals(5, published.size)
    }

    private companion object {
        val wifiSubnet = listOf(Prefix.parse("192.168.0.2/24"))
        val relayHeader = "relay_port=51821\nrelay_secret=${"ab".repeat(32)}\n"
        const val e2eeNasPeer = "e2ee_peer=CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg= 192.168.0.3:9999 10.77.0.4/32 15\n"
        val pagedHeader = "route_peers=2\nroute_revision=${"a".repeat(64)}\nroute_next=end\n"
        const val nasId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        const val nas = "route_peer=$nasId 10.77.0.4 NAS = Home\n"
        const val remote = "route_peer=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 10.77.0.5 Remote laptop\n"
        const val ssh = "route_peer=cccccccccccccccccccccccccccccccc 10.77.0.6 SSH host\n"
    }
}
