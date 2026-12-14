package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class TunnelMtuTest {
    private fun snapshot(transport: Transport, mtu: Int) = UnderlaySnapshot(
        network = "net",
        transport = transport,
        links = UnderlayLinks("rmnet0", emptySet(), emptySet(), mtu),
    )

    @Test
    fun wifiUsesDefaultMtuOnStandardLink() {
        assertEquals(DEFAULT_TUNNEL_MTU, tunnelMtu(snapshot(Transport.WIFI, 1500)))
        assertEquals(DEFAULT_TUNNEL_MTU, tunnelMtu(snapshot(Transport.WIFI, 0)))
    }

    @Test
    fun lteCapsMtuToAvoidCarrierBlackhole() {
        assertEquals(1296, tunnelMtu(snapshot(Transport.OTHER, 1420)))
        assertEquals(1280, tunnelMtu(snapshot(Transport.OTHER, 1400)))
        assertEquals(1280, tunnelMtu(snapshot(Transport.OTHER, 1280)))
    }

    @Test
    fun cellularWithUnknownMtuUsesConservativeMinimum() {
        assertEquals(MIN_TUNNEL_MTU, tunnelMtu(snapshot(Transport.OTHER, 0)))
    }
}
