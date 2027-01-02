package org.slopworks.warren.vpn

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TunnelControlStateTest {
    @Test
    fun phaseChangeCallbackFiresOnlyWhenPhaseChanges() {
        var tileUpdates = 0
        val control = TunnelControlState { tileUpdates++ }

        val gen = control.beginConnect()
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertEquals(1, tileUpdates)

        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, routesLoading = true))
        assertEquals(2, tileUpdates)

        val peer = PeerPath("1", "10.0.0.2", "Laptop", direct = true, wifi = true, encrypted = true)
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, peers = listOf(peer), routesLoading = false))
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED, peers = emptyList(), routesLoading = false))
        assertEquals(2, tileUpdates)

        control.publishIfCurrent(gen, VpnStatus(Phase.RECOVERING, failed = true))
        assertEquals(3, tileUpdates)
    }

    @Test
    fun disconnectBeforeServiceStartDisallowsStaleConnect() {
        var tileUpdates = 0
        val control = TunnelControlState { tileUpdates++ }

        val connectGen = control.beginConnect()
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(connectGen))

        val disconnectGen = control.beginDisconnect()
        assertFalse(control.isCurrentDesired(connectGen))
        assertEquals(false, control.desired)
        assertTrue(disconnectGen > connectGen)

        control.publish(VpnStatus(Phase.OFF))
        assertEquals(Phase.OFF, control.status.value.phase)
        assertEquals(2, tileUpdates)
    }

    @Test
    fun connectDuringDisconnectingPreventsOldStopFromResettingToOff() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect()
        control.publishIfCurrent(gen1, VpnStatus(Phase.CONNECTED))

        val disconnectGen = control.beginDisconnect()
        control.publishIfCurrent(disconnectGen, VpnStatus(Phase.DISCONNECTING))
        assertEquals(Phase.DISCONNECTING, control.status.value.phase)

        val gen3 = control.beginConnect()
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(gen3))

        assertFalse(control.finishStopIfCurrent(disconnectGen, failed = false))
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertTrue(control.isCurrentDesired(gen3))

        control.publishIfCurrent(gen1, VpnStatus(Phase.OFF))
        assertEquals(Phase.CONNECTING, control.status.value.phase)
    }

    @Test
    fun rapidOnOffOnKeepsFinalConnectDesiredAndActive() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect()
        val gen2 = control.beginDisconnect()
        val gen3 = control.beginConnect()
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
        val connectGen = control.beginConnect()
        assertEquals(connectGen, control.currentConnectGeneration())
        control.beginDisconnect()
        assertNull(control.currentConnectGeneration())

        val fresh = TunnelControlState()
        val restoreGen = fresh.beginRestore()!!
        assertNull(fresh.currentConnectGeneration())
        assertTrue(fresh.markRestoreDesired(restoreGen))
        assertEquals(restoreGen, fresh.currentConnectGeneration())
    }

    @Test
    fun restoreDoesNotClobberPendingOrActiveConnect() {
        val control = TunnelControlState()
        val connectGen = control.beginConnect()
        assertNull(control.beginRestore())
        assertEquals(connectGen, control.currentConnectGeneration())
        assertTrue(control.isCurrentDesired(connectGen))
        assertEquals(Phase.CONNECTING, control.status.value.phase)

        control.publishIfCurrent(connectGen, VpnStatus(Phase.CONNECTED))
        assertNull(control.beginRestore())
        assertEquals(connectGen, control.currentConnectGeneration())
        assertEquals(Phase.CONNECTED, control.status.value.phase)
    }

    @Test
    fun failConnectStartResetsDesiredOnlyForCurrentGeneration() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect()
        assertTrue(control.failConnectStart(gen1))
        assertEquals(false, control.desired)
        assertNull(control.currentConnectGeneration())
        assertTrue(control.finishStopIfCurrent(gen1, failed = false))
        assertEquals(Phase.OFF, control.status.value.phase)

        val gen2 = control.beginConnect()
        val gen3 = control.beginConnect()
        assertFalse(control.failConnectStart(gen2))
        assertEquals(true, control.desired)
        assertEquals(gen3, control.currentConnectGeneration())
    }

    @Test
    fun pauseForReplacementWithNoServiceInstanceResetsToOff() {
        var tileUpdates = 0
        val control = TunnelControlState { tileUpdates++ }
        val connectGen = control.beginConnect()
        assertEquals(Phase.CONNECTING, control.status.value.phase)

        val replaceGen = control.pauseForReplacement()
        assertTrue(control.finishStopIfCurrent(replaceGen, failed = false))
        assertEquals(Phase.OFF, control.status.value.phase)
        assertEquals(false, control.desired)
        assertFalse(control.isCurrentDesired(connectGen))
        assertEquals(2, tileUpdates)
    }

    @Test
    fun onServiceDestroyedPreservesFailedOffStatusAndInvalidatesStaleCoroutines() {
        var tileUpdates = 0
        val control = TunnelControlState { tileUpdates++ }
        control.beginConnect()
        val disconnectGen = control.beginDisconnect()
        assertTrue(control.finishStopIfCurrent(disconnectGen, failed = true))
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
        val before = tileUpdates

        control.onServiceDestroyed(ownedGeneration = disconnectGen)
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
        assertEquals(before, tileUpdates)
        assertTrue(control.generation > disconnectGen)

        control.publishIfCurrent(disconnectGen, VpnStatus(Phase.CONNECTED))
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
    }

    @Test
    fun onServiceDestroyedDoesNotClobberNewerPendingConnect() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect()
        control.publishIfCurrent(gen1, VpnStatus(Phase.CONNECTED))
        val disconnectGen = control.beginDisconnect()
        control.finishStopIfCurrent(disconnectGen, failed = false)

        val newConnectGen = control.beginConnect()
        control.onServiceDestroyed(ownedGeneration = disconnectGen)
        assertEquals(Phase.CONNECTING, control.status.value.phase)
        assertEquals(newConnectGen, control.generation)
        assertEquals(newConnectGen, control.currentConnectGeneration())
        assertTrue(control.isCurrentDesired(newConnectGen))
    }

    @Test
    fun onServiceDestroyedTransitionsActiveTunnelToOff() {
        val control = TunnelControlState()
        val gen = control.beginConnect()
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED))
        control.onServiceDestroyed(ownedGeneration = gen)

        assertEquals(Phase.OFF, control.status.value.phase)
        assertTrue(control.generation > gen)
        control.publishIfCurrent(gen, VpnStatus(Phase.CONNECTED))
        assertEquals(Phase.OFF, control.status.value.phase)
    }

    @Test
    fun beginDisconnectIfCurrentIgnoresStaleGenerationAndStopsCurrentGeneration() {
        val control = TunnelControlState()
        val gen1 = control.beginConnect()
        val gen2 = control.beginConnect()

        // Stale generation cannot tear down a newer connect generation.
        assertNull(control.beginDisconnectIfCurrent(gen1))
        assertEquals(true, control.desired)
        assertEquals(gen2, control.generation)
        assertEquals(Phase.CONNECTING, control.status.value.phase)

        // Matching generation transitions desired to false and advances generation.
        val disconnectGen = control.beginDisconnectIfCurrent(gen2)
        assertTrue(disconnectGen != null && disconnectGen > gen2)
        assertEquals(false, control.desired)
        assertFalse(control.isCurrentDesired(gen2))
        assertTrue(control.finishStopIfCurrent(disconnectGen!!, failed = true))
        assertEquals(VpnStatus(Phase.OFF, failed = true), control.status.value)
    }

    @Test
    fun hasObserversTracksStatusCollectorsWithoutDuplicateEmissions() = runBlocking {
        val control = TunnelControlState()
        val emissions = Channel<Boolean>(Channel.UNLIMITED)
        val observerJob = launch(start = CoroutineStart.UNDISPATCHED) {
            control.hasObservers.collect { emissions.send(it) }
        }

        // Starts false.
        assertFalse(withTimeout(2_000) { emissions.receive() })

        // First subscriber flips false -> true.
        val collector1 = launch(start = CoroutineStart.UNDISPATCHED) {
            control.status.collect {}
        }
        assertTrue(withTimeout(2_000) { emissions.receive() })

        // Second subscriber keeps true without duplicate emission.
        val collector2 = launch(start = CoroutineStart.UNDISPATCHED) {
            control.status.collect {}
        }
        repeat(3) { yield() }
        assertTrue(emissions.tryReceive().isFailure)

        // Cancelling one of two keeps true without duplicate emission.
        collector1.cancelAndJoin()
        repeat(3) { yield() }
        assertTrue(emissions.tryReceive().isFailure)

        // Cancelling the last subscriber flips true -> false.
        collector2.cancelAndJoin()
        assertFalse(withTimeout(2_000) { emissions.receive() })

        observerJob.cancelAndJoin()
    }
}
