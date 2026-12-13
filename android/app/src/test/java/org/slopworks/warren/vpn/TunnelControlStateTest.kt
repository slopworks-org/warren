package org.slopworks.warren.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelControlStateTest {
    @Test
    fun phaseChangeCallbackFiresOnlyWhenPhaseChanges() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val gen = control.beginConnect(onPhaseChange)
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertEquals(1, tileUpdates)

        // Same phase updates (peers, routesLoading, failed) do not trigger tile updates.
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, routesLoading = true), onPhaseChange)
        assertEquals(2, tileUpdates)

        val peer = PeerPath(id = "1", name = "Laptop", address = "10.0.0.2", direct = true, wifi = true, encrypted = true)
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, peers = listOf(peer), routesLoading = false), onPhaseChange)
        assertEquals(2, tileUpdates)

        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, peers = emptyList(), routesLoading = false), onPhaseChange)
        assertEquals(2, tileUpdates)

        control.publishIfCurrent(gen, VpnStatus(Phase.RECOVERING, failed = true), onPhaseChange)
        assertEquals(3, tileUpdates)
    }

    @Test
    fun disconnectBeforeServiceStartDisallowsStaleConnect() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val connectGen = control.beginConnect(onPhaseChange)
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(connectGen))

        val disconnectGen = control.beginDisconnect()
        assertFalse(control.isCurrentDesired(connectGen))
        assertEquals(false, control.desired)
        assertTrue(disconnectGen > connectGen)

        control.publish(VpnStatus(Phase.OFF), onPhaseChange)
        assertEquals(Phase.OFF, control.status.value.phase)
        assertEquals(2, tileUpdates)
    }

    @Test
    fun connectDuringDisconnectingPreventsOldStopFromResettingToOff() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val gen1 = control.beginConnect(onPhaseChange)
        control.publishIfCurrent(gen1, VpnStatus(Phase.CONNECTED), onPhaseChange)

        val disconnectGen = control.beginDisconnect()
        control.publishIfCurrent(disconnectGen, VpnStatus(Phase.DISCONNECTING), onPhaseChange)
        assertEquals(Phase.DISCONNECTING, control.status.value.phase)

        // User taps connect again before old teardown completes.
        val gen3 = control.beginConnect(onPhaseChange)
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(gen3))

        // Old stopTunnel completion arrives after new connect; it must not set OFF.
        assertFalse(control.finishStopIfCurrent(disconnectGen, failed = false, onPhaseChange))
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(gen3))

        // Stale session callbacks from gen1 must also be ignored.
        control.publishIfCurrent(gen1, VpnStatus(Phase.OFF), onPhaseChange)
        assertEquals(Phase.CONNECTING, control.status.value.phase)
    }

    @Test
    fun rapidOnOffOnKeepsFinalConnectDesiredAndActive() {
        val control = TunnelControlState()
        val onPhaseChange = {}

        val gen1 = control.beginConnect(onPhaseChange)
        val gen2 = control.beginDisconnect()
        val gen3 = control.beginConnect(onPhaseChange)

        assertTrue(gen1 < gen2 && gen2 < gen3)
        assertFalse(control.isCurrentDesired(gen1))
        assertFalse(control.isCurrentDesired(gen2))
        assertTrue(control.isCurrentDesired(gen3))
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertEquals(true, control.desired)
    }

    @Test
    fun currentConnectGenerationMatchesDesiredTrueOnly() {
        val control = TunnelControlState()
        assertNull(control.currentConnectGeneration())

        val connectGen = control.beginConnect {}
        assertEquals(connectGen, control.currentConnectGeneration())

        control.beginDisconnect()
        assertNull(control.currentConnectGeneration())

        val fresh = TunnelControlState()
        val restoreGen = fresh.beginRestore()!!
        assertNull(fresh.currentConnectGeneration())
        assertTrue(fresh.markRestoreDesired(restoreGen) {})
        assertEquals(restoreGen, fresh.currentConnectGeneration())
    }

    @Test
    fun restoreDoesNotClobberPendingOrActiveConnect() {
        val control = TunnelControlState()
        val connectGen = control.beginConnect {}

        assertNull(control.beginRestore())
        assertEquals(connectGen, control.currentConnectGeneration())
        assertTrue(control.isCurrentDesired(connectGen))
        assertEquals(Phase.CONNECTING, control.status.value.phase)

        control.publishIfCurrent(connectGen, VpnStatus(Phase.CONNECTED)) {}
        assertNull(control.beginRestore())
        assertEquals(connectGen, control.currentConnectGeneration())
        assertEquals(Phase.CONNECTED, control.status.value.phase)
    }

    @Test
    fun failConnectStartResetsDesiredOnlyForCurrentGeneration() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect {}
        assertTrue(control.failConnectStart(gen1))
        assertEquals(false, control.desired)
        assertNull(control.currentConnectGeneration())
        assertTrue(control.finishStopIfCurrent(gen1, failed = false) {})
        assertEquals(Phase.OFF, control.status.value.phase)

        val gen2 = control.beginConnect {}
        val gen3 = control.beginConnect {}
        assertFalse(control.failConnectStart(gen2))
        assertEquals(true, control.desired)
        assertEquals(gen3, control.currentConnectGeneration())
    }

    @Test
    fun pauseForReplacementWithNoServiceInstanceResetsToOff() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val connectGen = control.beginConnect(onPhaseChange)
        assertEquals(Phase.CONNECTING, control.status.value.phase)

        val replaceGen = control.pauseForReplacement()
        assertTrue(control.finishStopIfCurrent(replaceGen, failed = false, onPhaseChange))
        assertEquals(Phase.OFF, control.status.value.phase)
        assertEquals(false, control.desired)
        assertFalse(control.isCurrentDesired(connectGen))
        assertEquals(2, tileUpdates)
    }

    @Test
    fun onServiceDestroyedPreservesFailedOffStatusAndInvalidatesStaleCoroutines() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        control.beginConnect(onPhaseChange)
        val disconnectGen = control.beginDisconnect()
        assertTrue(control.finishStopIfCurrent(disconnectGen, failed = true, onPhaseChange))
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
        val updatesBeforeDestroy = tileUpdates

        control.onServiceDestroyed(ownedGeneration = disconnectGen, onPhaseChange)
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
        assertEquals(updatesBeforeDestroy, tileUpdates)
        assertTrue(control.generation > disconnectGen)

        control.publishIfCurrent(disconnectGen, VpnStatus(Phase.CONNECTED), onPhaseChange)
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
    }

    @Test
    fun onServiceDestroyedDoesNotClobberNewerPendingConnect() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val gen1 = control.beginConnect(onPhaseChange)
        control.publishIfCurrent(gen1, VpnStatus(Phase.CONNECTED), onPhaseChange)
        val disconnectGen = control.beginDisconnect()
        control.finishStopIfCurrent(disconnectGen, failed = false, onPhaseChange)

        val newConnectGen = control.beginConnect(onPhaseChange)
        control.onServiceDestroyed(ownedGeneration = disconnectGen, onPhaseChange)

        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertEquals(newConnectGen, control.generation)
        assertEquals(newConnectGen, control.currentConnectGeneration())
        assertTrue(control.isCurrentDesired(newConnectGen))
    }

    @Test
    fun onServiceDestroyedTransitionsActiveTunnelToOff() {
        val control = TunnelControlState()
        var tileUpdates = 0
        val onPhaseChange: () -> Unit = { tileUpdates++ }

        val gen = control.beginConnect(onPhaseChange)
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED), onPhaseChange)
        control.onServiceDestroyed(ownedGeneration = gen, onPhaseChange)

        assertEquals(Phase.OFF, control.status.value.phase)
        assertTrue(control.generation > gen)
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED), onPhaseChange)
        assertEquals(Phase.OFF, control.status.value.phase)
    }
}
