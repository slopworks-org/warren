package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Prefix
import java.net.InetAddress

class UnderlayTest {
    private fun ip(s: String) = InetAddress.getByName(s)
    private fun route(address: String, bits: Int, gateway: String? = null) = Route(ip(address), bits, gateway)
    private data class Route(override val destination: InetAddress, override val prefixLength: Int, val gateway: String?) : UnderlayRoute {
        override val unicast = true
    }

    private val ipv4 = ip("192.168.1.7") to 24
    private val ipv6 = ip("2001:db8::1") to 64
    private val links = UnderlayLinks("wlan0", setOf(ipv4, ipv6), emptySet(), 1500)
    private val wifiV4 = route("0.0.0.0", 0, "10.0.2.2")
    private val wifiV6 = route("::", 0, "fe80::2")
    private val wifi = UnderlayLinks(
        "wlan0", setOf(ip("10.0.2.16") to 24, ip("fe80::5161:8a83:6339:b377") to 64),
        setOf(wifiV4, route("10.0.2.0", 24), route("fe80::", 64)), 0,
    )
    private val dualStack = wifi.copy(
        addresses = wifi.addresses + setOf(ip("fec0::5b65:12f0:a261:6b86") to 64, ip("fec0::6dd5:ce85:5529:3822") to 64),
        routes = wifi.routes + setOf(wifiV6, route("fec0::", 64)),
    )

    @Test
    fun wifiIpv6ProvisioningAfterCellularHandoverKeepsFirstWifiSession() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val cellular = links.copy(interfaceName = "rmnet0")
        tracker.available(101); tracker.capabilities(101, Transport.OTHER); tracker.properties(101, cellular)
        tracker.available(105); tracker.capabilities(105, Transport.WIFI); tracker.properties(105, wifi)
        tracker.capabilities(105, Transport.WIFI); tracker.lost(101)
        tracker.properties(105, dualStack); tracker.properties(105, dualStack)

        assertEquals(listOf(UnderlaySnapshot(101, Transport.OTHER, cellular), null, UnderlaySnapshot(105, Transport.WIFI, wifi)), changes)
        assertEquals(listOf(Prefix.parse("10.0.2.16/24")), changes.last()?.lan)
    }

    @Test
    fun removalOrReplacementAfterSuppressedAdditionStillRebinds() {
        val changedLinks = listOf(
            wifi,
            dualStack.copy(addresses = dualStack.addresses - (ip("fec0::5b65:12f0:a261:6b86") to 64)),
            dualStack.copy(addresses = dualStack.addresses.filterNot { it.first == ip("10.0.2.16") }.toSet()),
            dualStack.copy(addresses = dualStack.addresses - (ip("10.0.2.16") to 24) + (ip("10.0.2.16") to 25)),
            dualStack.copy(routes = dualStack.routes - wifiV6),
            dualStack.copy(routes = dualStack.routes - wifiV4 + wifiV4.copy(gateway = "10.0.2.1")),
            dualStack.copy(routes = dualStack.routes + wifiV6.copy(gateway = "fe80::3")),
            dualStack.copy(mtu = 1400),
        )
        for (changed in changedLinks) {
            val changes = mutableListOf<UnderlaySnapshot<Int>?>()
            val tracker = UnderlayTracker<Int> { changes.add(it) }
            tracker.available(105); tracker.capabilities(105, Transport.WIFI)
            tracker.properties(105, wifi); tracker.properties(105, dualStack); tracker.properties(105, changed)
            assertEquals(changed.toString(), listOf(UnderlaySnapshot(105, Transport.WIFI, wifi), UnderlaySnapshot(105, Transport.WIFI, changed)), changes)
        }
    }

    @Test
    fun ipv6AdditionStillPublishesWhenIpv4WasNotReadyOrTransportChanged() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val noDefault = wifi.copy(routes = wifi.routes - wifiV4)
        val ipv6Ready = dualStack.copy(routes = dualStack.routes - wifiV4)
        tracker.available(105); tracker.capabilities(105, Transport.WIFI)
        tracker.properties(105, noDefault); tracker.properties(105, ipv6Ready)
        tracker.capabilities(105, Transport.ETHERNET); tracker.lost(105)
        assertEquals(listOf(
            UnderlaySnapshot(105, Transport.WIFI, noDefault),
            UnderlaySnapshot(105, Transport.WIFI, ipv6Ready),
            UnderlaySnapshot(105, Transport.ETHERNET, ipv6Ready),
            null,
        ), changes)
    }

    @Test
    fun preservedSessionCanResolveNewAaaaAfterItsSavedAFails() {
        val hub = Endpoint("hub.example", 51820)
        val (a, aaaa) = ip("192.0.2.1") to ip("2001:db8::1")
        var answers = arrayOf(a)
        val sequences = mutableListOf<HubEndpoints>()
        val tracker = UnderlayTracker<Int> { if (it != null) sequences.add(HubEndpoints { answers }) }
        tracker.available(105); tracker.capabilities(105, Transport.WIFI); tracker.properties(105, wifi)
        val endpoints = sequences.single()
        assertEquals(a.hostAddress, endpoints.select(hub).host)

        answers = arrayOf(aaaa)
        tracker.properties(105, dualStack)
        assertEquals(1, sequences.size)
        endpoints.failed()
        assertEquals(aaaa.hostAddress, endpoints.select(hub).host)
    }

    @Test
    fun duplicateCallbacksAndAddressOrderPreserveTheSession() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        tracker.available(1); tracker.capabilities(1, Transport.WIFI); tracker.properties(1, links)
        repeat(4) {
            tracker.available(1); tracker.capabilities(1, Transport.WIFI)
            tracker.properties(1, links.copy(addresses = setOf(ipv6, ipv4)))
        }
        assertEquals(listOf(UnderlaySnapshot(1, Transport.WIFI, links)), changes)
        assertEquals(listOf(Prefix.parse("192.168.1.7/24")), changes.single()?.lan)
    }

    @Test
    fun realLinkChangesAndHandoverPublishNewSessions() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val changedAddress = links.copy(addresses = setOf(ipv4, ip("2001:db8::2") to 64))
        val changedLink = changedAddress.copy(mtu = 1440)
        tracker.available(1); tracker.properties(1, links); tracker.capabilities(1, Transport.WIFI)
        tracker.properties(1, changedAddress); tracker.properties(1, changedLink)
        tracker.available(2); tracker.lost(1); tracker.capabilities(1, Transport.OTHER); tracker.properties(1, links)
        tracker.properties(2, changedLink); tracker.capabilities(2, Transport.WIFI); tracker.lost(2)

        assertEquals(listOf(
            UnderlaySnapshot(1, Transport.WIFI, links), UnderlaySnapshot(1, Transport.WIFI, changedAddress),
            UnderlaySnapshot(1, Transport.WIFI, changedLink), null, UnderlaySnapshot(2, Transport.WIFI, changedLink), null,
        ), changes)
    }

    @Test
    fun underlayDnsOnlyChangesUpdateInPlaceWithoutTransportRebuild() {
        val (dns1, dns2, dnsV6) = Triple(ip("1.1.1.1"), ip("8.8.8.8"), ip("2001:4860:4860::8888"))
        assertEquals(listOf(dns1, dnsV6), sanitizeUnderlayDns(listOf(ip("127.0.0.1"), dns1, ip("0.0.0.0"), dns1, dnsV6)))

        val s1 = UnderlaySnapshot(105, Transport.WIFI, wifi, listOf(dns1))
        val s2 = UnderlaySnapshot(105, Transport.WIFI, wifi, listOf(dns2, dns1))
        val s3 = UnderlaySnapshot(105, Transport.WIFI, dualStack, listOf(dns2, dnsV6))
        val s4 = UnderlaySnapshot(105, Transport.WIFI, wifi, listOf(dns2))
        assertTrue(s1.sameTransportAs(s2))
        assertFalse(s2.sameTransportAs(s3))

        val observedDns = mutableListOf<List<InetAddress>>()
        val transportEmissions = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int>(onDnsServers = observedDns::add) { transportEmissions.add(it) }
        tracker.available(105); tracker.capabilities(105, Transport.WIFI)
        tracker.properties(105, wifi, listOf(dns1))
        tracker.properties(105, wifi, listOf(dns2, dns1))
        tracker.properties(105, dualStack, listOf(dns2, dnsV6))
        tracker.properties(105, wifi, listOf(dns2))
        tracker.lost(105)

        assertEquals(listOf(s1, s4, null), transportEmissions)
        assertEquals(listOf(listOf(dns1), listOf(dns2, dns1), listOf(dns2, dnsV6), listOf(dns2), emptyList()), observedDns)
    }

    @Test
    fun wifiIpv6RemovalWithUnchangedDnsStillRebinds() {
        val dns1 = ip("1.1.1.1")
        val observedDns = mutableListOf<List<InetAddress>>()
        val transportEmissions = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int>(onDnsServers = observedDns::add) { transportEmissions.add(it) }
        tracker.available(105); tracker.capabilities(105, Transport.WIFI)
        tracker.properties(105, wifi, listOf(dns1))
        tracker.properties(105, dualStack, listOf(dns1))
        tracker.properties(105, wifi, listOf(dns1))

        val expected = UnderlaySnapshot(105, Transport.WIFI, wifi, listOf(dns1))
        assertEquals(listOf(expected, expected), transportEmissions)
        assertEquals(listOf(listOf(dns1), listOf(dns1), listOf(dns1)), observedDns)
    }

    @Test
    fun cellularIpv6ProvisioningAndPrivacyAddressAdditionsKeepSession() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val cellularV4 = wifi.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val cellularDualStack = dualStack.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val cellularIpv6Only = UnderlayLinks("rmnet_data1", setOf(ip("2001:db8::1") to 64), setOf(wifiV6, route("2001:db8::", 64)), 1420)
        val cellularIpv6WithPrivacy = cellularIpv6Only.copy(addresses = cellularIpv6Only.addresses + (ip("2001:db8::cafe") to 64))

        tracker.available(201); tracker.capabilities(201, Transport.OTHER)
        tracker.properties(201, cellularV4); tracker.properties(201, cellularDualStack)
        tracker.available(202); tracker.capabilities(202, Transport.OTHER)
        tracker.properties(202, cellularIpv6Only); tracker.properties(202, cellularIpv6WithPrivacy); tracker.properties(202, cellularIpv6Only)

        assertEquals(listOf(
            UnderlaySnapshot(201, Transport.OTHER, cellularV4), null,
            UnderlaySnapshot(202, Transport.OTHER, cellularIpv6Only), UnderlaySnapshot(202, Transport.OTHER, cellularIpv6Only),
        ), changes)
    }

    @Test
    fun wifiTwoStageUlaThenGuaProvisioningKeepsSession() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val ulaStage = wifi.copy(
            addresses = wifi.addresses + (ip("fdd0:1234:5678::42") to 64),
            routes = wifi.routes + route("fdd0:1234:5678::", 64),
        )
        val guaStage = ulaStage.copy(
            addresses = ulaStage.addresses + (ip("2a02:db8:1::99") to 64),
            routes = ulaStage.routes + setOf(route("2a02:db8:1::", 64), wifiV6),
        )
        val secondDefault = guaStage.copy(
            routes = guaStage.routes + wifiV6.copy(gateway = "fe80::99"),
        )

        tracker.available(105); tracker.capabilities(105, Transport.WIFI)
        tracker.properties(105, wifi)
        tracker.properties(105, ulaStage)
        tracker.properties(105, guaStage)
        assertEquals(listOf(UnderlaySnapshot(105, Transport.WIFI, wifi)), changes)

        // Adding a conflicting second IPv6 default route must still rebind.
        tracker.properties(105, secondDefault)
        assertEquals(listOf(
            UnderlaySnapshot(105, Transport.WIFI, wifi),
            UnderlaySnapshot(105, Transport.WIFI, secondDefault),
        ), changes)
    }

    @Test
    fun ipv6OnlyCellularAdditionalUnicastPrefixRouteKeepsSession() {
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int> { changes.add(it) }
        val ipv6Only = UnderlayLinks(
            "rmnet_data1",
            setOf(ip("2001:db8::1") to 64),
            setOf(wifiV6, route("2001:db8::", 64)),
            1420,
        )
        val withNat64AndPrivacy = ipv6Only.copy(
            addresses = ipv6Only.addresses + (ip("2001:db8::beef") to 64),
            routes = ipv6Only.routes + route("64:ff9b::", 96),
        )
        val withBroadPrefix = withNat64AndPrivacy.copy(
            routes = withNat64AndPrivacy.routes + route("2000::", 3),
        )

        tracker.available(301); tracker.capabilities(301, Transport.OTHER)
        tracker.properties(301, ipv6Only)
        tracker.properties(301, withNat64AndPrivacy)
        assertEquals(listOf(UnderlaySnapshot(301, Transport.OTHER, ipv6Only)), changes)

        // Overly broad prefix (< /10) must still trigger a rebind.
        tracker.properties(301, withBroadPrefix)
        assertEquals(listOf(
            UnderlaySnapshot(301, Transport.OTHER, ipv6Only),
            UnderlaySnapshot(301, Transport.OTHER, withBroadPrefix),
        ), changes)
    }

    @Test
    fun suspendedAndResumedOnSameNetworkEmitsTransitionsAndRestoresDns() {
        val dns = listOf(ip("1.1.1.1"), ip("8.8.8.8"))
        val cellular = links.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val active = UnderlaySnapshot(101, Transport.OTHER, cellular, dns, suspended = false)
        val suspended = active.copy(suspended = true)
        assertFalse(active.sameTransportAs(suspended))

        val observedDns = mutableListOf<List<InetAddress>>()
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int>(onDnsServers = observedDns::add) { changes.add(it) }
        tracker.available(101)
        tracker.capabilities(101, Transport.OTHER, suspended = false)
        tracker.properties(101, cellular, dns)
        tracker.capabilities(101, Transport.OTHER, suspended = true)
        tracker.capabilities(101, Transport.OTHER, suspended = false)

        assertEquals(listOf(active, suspended, active), changes)
        assertEquals(listOf(dns, emptyList(), dns), observedDns)
    }

    @Test
    fun startingAlreadySuspendedDelaysActiveEmissionUntilResumed() {
        val dns = listOf(ip("9.9.9.9"))
        val cellular = links.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val expectedSuspended = UnderlaySnapshot(101, Transport.OTHER, cellular, dns, suspended = true)
        val expectedActive = expectedSuspended.copy(suspended = false)

        // Order 1: capabilities before properties.
        val dns1 = mutableListOf<List<InetAddress>>()
        val changes1 = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker1 = UnderlayTracker<Int>(onDnsServers = dns1::add) { changes1.add(it) }
        tracker1.available(101)
        tracker1.capabilities(101, Transport.OTHER, suspended = true)
        tracker1.properties(101, cellular, dns)
        assertTrue(changes1.all { it?.suspended == true })
        assertEquals(listOf(expectedSuspended), changes1)
        assertEquals(listOf(emptyList<InetAddress>()), dns1)
        tracker1.capabilities(101, Transport.OTHER, suspended = false)
        assertEquals(listOf(expectedSuspended, expectedActive), changes1)
        assertEquals(listOf(emptyList(), dns), dns1)

        // Order 2: properties before capabilities.
        val dns2 = mutableListOf<List<InetAddress>>()
        val changes2 = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker2 = UnderlayTracker<Int>(onDnsServers = dns2::add) { changes2.add(it) }
        tracker2.available(101)
        tracker2.properties(101, cellular, dns)
        tracker2.capabilities(101, Transport.OTHER, suspended = true)
        assertTrue(changes2.all { it?.suspended == true })
        assertEquals(listOf(expectedSuspended), changes2)
        assertEquals(listOf(emptyList<InetAddress>()), dns2)
        tracker2.capabilities(101, Transport.OTHER, suspended = false)
        assertEquals(listOf(expectedSuspended, expectedActive), changes2)
        assertEquals(listOf(emptyList(), dns), dns2)
    }

    @Test
    fun updatesWhileSuspendedAreSuppressedAndAppliedOnResume() {
        val dns1 = listOf(ip("1.1.1.1"))
        val dns2 = listOf(ip("8.8.4.4"))
        val cellular1 = links.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val cellular2 = cellular1.copy(addresses = setOf(ip("100.64.0.2") to 24), mtu = 1380)

        val observedDns = mutableListOf<List<InetAddress>>()
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int>(onDnsServers = observedDns::add) { changes.add(it) }
        tracker.available(101)
        tracker.capabilities(101, Transport.OTHER, suspended = false)
        tracker.properties(101, cellular1, dns1)
        tracker.capabilities(101, Transport.OTHER, suspended = true)

        // Simulate VALIDATED dropping (duplicate suspended capabilities) and link/DNS churn while suspended.
        tracker.capabilities(101, Transport.OTHER, suspended = true)
        tracker.properties(101, cellular2, dns1)
        tracker.properties(101, cellular2, dns2)
        tracker.capabilities(101, Transport.OTHER, suspended = true)

        val active1 = UnderlaySnapshot(101, Transport.OTHER, cellular1, dns1, suspended = false)
        val suspended1 = active1.copy(suspended = true)
        assertEquals(listOf(active1, suspended1), changes)
        assertEquals(listOf(dns1, emptyList()), observedDns)

        tracker.capabilities(101, Transport.OTHER, suspended = false)
        val active2 = UnderlaySnapshot(101, Transport.OTHER, cellular2, dns2, suspended = false)
        assertEquals(listOf(active1, suspended1, active2), changes)
        assertEquals(listOf(dns1, emptyList(), dns2), observedDns)
    }

    @Test
    fun suspendedThenLostAndSuspendedThenSwitchToWifi() {
        val dns = listOf(ip("1.1.1.1"))
        val cellular = links.copy(interfaceName = "rmnet_data0", mtu = 1420)
        val observedDns = mutableListOf<List<InetAddress>>()
        val changes = mutableListOf<UnderlaySnapshot<Int>?>()
        val tracker = UnderlayTracker<Int>(onDnsServers = observedDns::add) { changes.add(it) }

        // Suspended -> lost ignores stale callbacks on the lost network.
        tracker.available(101)
        tracker.capabilities(101, Transport.OTHER, suspended = false)
        tracker.properties(101, cellular, dns)
        tracker.capabilities(101, Transport.OTHER, suspended = true)
        tracker.lost(101)
        tracker.capabilities(101, Transport.OTHER, suspended = false)
        tracker.properties(101, cellular, dns)

        val cellActive = UnderlaySnapshot(101, Transport.OTHER, cellular, dns, suspended = false)
        val cellSuspended = cellActive.copy(suspended = true)
        assertEquals(listOf(cellActive, cellSuspended, null), changes)
        assertEquals(listOf(dns, emptyList(), emptyList()), observedDns)

        // Suspended cellular -> switch to Wi-Fi resets suspended flag and publishes Wi-Fi immediately.
        tracker.available(101)
        tracker.capabilities(101, Transport.OTHER, suspended = false)
        tracker.properties(101, cellular, dns)
        tracker.capabilities(101, Transport.OTHER, suspended = true)
        tracker.available(105)
        tracker.properties(105, wifi, dns)
        tracker.capabilities(105, Transport.WIFI)

        val wifiActive = UnderlaySnapshot(105, Transport.WIFI, wifi, dns, suspended = false)
        assertEquals(
            listOf(cellActive, cellSuspended, null, cellActive, cellSuspended, null, wifiActive),
            changes,
        )
        assertEquals(listOf(dns, emptyList(), emptyList(), dns, emptyList(), emptyList(), dns), observedDns)
    }
}
