package org.slopworks.warren.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetAddress

class SuspendedUnderlayTest {
    private data class Route(override val destination: InetAddress, override val prefixLength: Int) : UnderlayRoute {
        override val unicast = true
    }

    private val cellular = UnderlayLinks(
        "rmnet_data0",
        setOf(ip("100.64.0.10") to 24),
        setOf(Route(ip("0.0.0.0"), 0)),
        1420,
    )
    private val cellularUpdated = cellular.copy(
        addresses = setOf(ip("100.64.0.11") to 24),
        mtu = 1380,
    )
    private val wifi = UnderlayLinks(
        "wlan0",
        setOf(ip("192.168.1.42") to 24),
        setOf(Route(ip("0.0.0.0"), 0), Route(ip("192.168.1.0"), 24)),
        1500,
    )
    private val cellularDns = listOf(ip("1.1.1.1"))
    private val updatedDns = listOf(ip("8.8.4.4"))
    private val wifiDns = listOf(ip("192.168.1.1"))

    private class Harness(
        private val runSessionImpl: suspend Harness.(UnderlaySnapshot<Int>, HubEndpoints) -> Boolean = { _, _ -> awaitCancellation() },
        private val waitImpl: suspend Harness.(Long) -> Unit = { awaitCancellation() },
        private val canRetryImpl: () -> Boolean = { true },
    ) {
        val statusEvents = mutableListOf<VpnStatus>()
        val dnsUpdates = mutableListOf<List<InetAddress>>()
        val createdEndpoints = mutableListOf<HubEndpoints>()
        val sessionNetworks = mutableListOf<UnderlaySnapshot<Int>>()
        val waits = mutableListOf<Long>()
        val control = TunnelControlState()
        val generation = control.beginConnect()
        val healthy = HealthySessionTracker(HEALTHY_RESET_NANOS)
        var nowNanos = 1_000_000_000L
        var attempts = 0
        var cancellations = 0
        val attemptStarted = Channel<Int>(Channel.UNLIMITED)
        val waitStarted = Channel<Long>(Channel.UNLIMITED)
        private val underlayChannel = Channel<UnderlaySnapshot<Int>?>(Channel.CONFLATED)

        val tracker = UnderlayTracker<Int>(
            onDnsServers = { dnsUpdates.add(it) },
            publish = { underlayChannel.trySend(it) },
        )

        fun publishStatus(value: VpnStatus) {
            healthy.onPhase(value.phase, nowNanos)
            control.publishIfCurrent(generation, value)
            statusEvents.add(value)
        }

        fun launchIn(scope: CoroutineScope): Job = scope.launch {
            runUnderlayTunnel(
                underlays = underlayChannel.receiveAsFlow(),
                desired = { control.isCurrentDesired(generation) },
                healthy = healthy,
                nowNanos = { nowNanos },
                createEndpoints = { HubEndpoints { arrayOf(ip("192.0.2.1")) }.also(createdEndpoints::add) },
                runSession = { network, endpoints ->
                    val index = ++attempts
                    sessionNetworks.add(network)
                    attemptStarted.trySend(index)
                    try {
                        runSessionImpl(network, endpoints)
                    } catch (e: CancellationException) {
                        cancellations++
                        throw e
                    }
                },
                onStatus = ::publishStatus,
                onNoActiveProfile = { control.beginDisconnectIfCurrent(generation) },
                canRetry = canRetryImpl,
                wait = { millis ->
                    waits.add(millis)
                    waitStarted.trySend(millis)
                    waitImpl(millis)
                },
            )
        }

        suspend fun drain() {
            repeat(8) { yield() }
        }
    }

    @Test
    fun ninetyEightSecondSuspendedDeadZonePerformsZeroRebuildsAndRecoversImmediately() = runBlocking {
        // Before: without suspended signalling, the 98s dead zone tears down and rebuilds repeatedly.
        var beforeElapsedMs = 0L
        val beforeFinished = CompletableDeferred<Unit>()
        val before = Harness(
            runSessionImpl = { _, _ ->
                beforeElapsedMs += 10_000L // simulated connect/handshake timeout
                nowNanos += 10_000_000_000L
                throw IOException("cellular dead zone")
            },
            waitImpl = { backoff ->
                beforeElapsedMs += backoff
                nowNanos += backoff * 1_000_000L
                if (beforeElapsedMs >= 98_000L) {
                    beforeFinished.complete(Unit)
                    awaitCancellation()
                }
            },
        )
        val beforeJob = before.launchIn(this)
        before.tracker.available(101)
        before.tracker.capabilities(101, Transport.OTHER, suspended = false)
        before.tracker.properties(101, cellular, cellularDns)
        beforeFinished.await()
        beforeJob.cancelAndJoin()

        assertTrue("expected repeated rebuilds before fix, got ${before.attempts}", before.attempts >= 4)
        assertEquals(listOf(1000L, 2000L, 4000L, 8000L), before.waits.take(4))
        assertTrue(before.statusEvents.any { it.failed })

        // After: with NOT_SUSPENDED dropped, the dead zone performs 0 rebuilds and recovers immediately on resume.
        val after = Harness(
            runSessionImpl = { _, _ ->
                publishStatus(VpnStatus(Phase.CONNECTED))
                awaitCancellation()
            },
        )
        val afterJob = after.launchIn(this)
        after.tracker.available(101)
        after.tracker.capabilities(101, Transport.OTHER, suspended = false)
        after.tracker.properties(101, cellular, cellularDns)
        assertEquals(1, after.attemptStarted.receive())
        after.drain()
        assertEquals(VpnStatus(Phase.CONNECTED), after.control.status.value)

        // Session stays healthy past the 10s threshold before entering the dead zone.
        after.nowNanos += 15_000_000_000L
        after.tracker.capabilities(101, Transport.OTHER, suspended = true)
        after.drain()

        assertEquals(1, after.cancellations)
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), after.control.status.value)
        assertTrue(after.statusEvents.none { it.failed })
        assertEquals(emptyList<InetAddress>(), after.dnsUpdates.last())

        // Simulate 98 seconds of dead zone with VALIDATED loss and link/DNS updates while suspended.
        after.tracker.capabilities(101, Transport.OTHER, suspended = true)
        after.nowNanos += 30_000_000_000L
        after.tracker.properties(101, cellularUpdated, cellularDns)
        after.nowNanos += 34_000_000_000L
        after.tracker.properties(101, cellularUpdated, updatedDns)
        after.nowNanos += 34_000_000_000L
        after.tracker.capabilities(101, Transport.OTHER, suspended = true)
        after.drain()

        assertEquals(1, after.attempts)
        assertTrue(after.waits.isEmpty())
        assertTrue(after.statusEvents.none { it.failed })

        // Resume cellular -> immediate rebuild with fresh HubEndpoints and latest links/DNS.
        after.tracker.capabilities(101, Transport.OTHER, suspended = false)
        assertEquals(2, after.attemptStarted.receive())
        after.drain()

        assertEquals(2, after.createdEndpoints.size)
        assertNotSame(after.createdEndpoints[0], after.createdEndpoints[1])
        assertTrue(after.waits.isEmpty())
        assertFalse(after.sessionNetworks.last().suspended)
        assertEquals(cellularUpdated, after.sessionNetworks.last().links)
        assertEquals(updatedDns, after.sessionNetworks.last().dnsServers)
        assertEquals(updatedDns, after.dnsUpdates.last())
        assertEquals(VpnStatus(Phase.CONNECTED), after.control.status.value)
        afterJob.cancelAndJoin()
    }

    @Test
    fun preSuspendBackoffLoopCancelsImmediatelyAndResetsBackoffOnResume() = runBlocking {
        var resumed = false
        val harness = Harness(
            runSessionImpl = { _, _ -> throw IOException("transient failure") },
            waitImpl = { backoff ->
                if (resumed || backoff >= 4000L) awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.tracker.properties(101, cellular, cellularDns)

        assertEquals(1, harness.attemptStarted.receive())
        assertEquals(1000L, harness.waitStarted.receive())
        assertEquals(2, harness.attemptStarted.receive())
        assertEquals(2000L, harness.waitStarted.receive())
        assertEquals(3, harness.attemptStarted.receive())
        assertEquals(4000L, harness.waitStarted.receive())
        harness.drain()
        assertEquals(3, harness.attempts)
        assertEquals(VpnStatus(Phase.RECOVERING, failed = true), harness.control.status.value)

        // Suspend arrives while sitting in 4000ms backoff -> cancels backoff, clears failed banner.
        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.drain()
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), harness.control.status.value)
        assertEquals(3, harness.attempts)

        // Resume -> immediate attempt, and if it fails again, backoff starts fresh at 1000ms (not 8000ms).
        resumed = true
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        assertEquals(4, harness.attemptStarted.receive())
        assertEquals(1000L, harness.waitStarted.receive())
        assertEquals(listOf(1000L, 2000L, 4000L, 1000L), harness.waits)
        job.cancelAndJoin()
    }

    @Test
    fun conflatedSuspendAndResumeFromBackoffStillRecoversImmediatelyWithResetBackoff() = runBlocking {
        var resumed = false
        val harness = Harness(
            runSessionImpl = { _, _ -> throw IOException("transient failure") },
            waitImpl = { backoff ->
                if (resumed || backoff >= 4000L) awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.tracker.properties(101, cellular, cellularDns)

        assertEquals(1, harness.attemptStarted.receive())
        assertEquals(1000L, harness.waitStarted.receive())
        assertEquals(2, harness.attemptStarted.receive())
        assertEquals(2000L, harness.waitStarted.receive())
        assertEquals(3, harness.attemptStarted.receive())
        assertEquals(4000L, harness.waitStarted.receive())
        harness.drain()
        assertEquals(3, harness.attempts)
        assertEquals(VpnStatus(Phase.RECOVERING, failed = true), harness.control.status.value)

        // Emit suspended=true and suspended=false back-to-back without draining so Channel.CONFLATED drops suspended=true.
        resumed = true
        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)

        assertEquals(4, harness.attemptStarted.receive())
        assertEquals(1000L, harness.waitStarted.receive())
        assertEquals(2, harness.createdEndpoints.size)
        assertNotSame(harness.createdEndpoints[0], harness.createdEndpoints[1])
        assertEquals(
            listOf(
                VpnStatus(Phase.RECOVERING, failed = false),
                VpnStatus(Phase.RECOVERING, failed = true),
            ),
            harness.statusEvents.takeLast(2),
        )
        assertEquals(listOf(1000L, 2000L, 4000L, 1000L), harness.waits)
        assertEquals(cellularDns, harness.dnsUpdates.last())
        job.cancelAndJoin()
    }

    @Test
    fun startingAlreadySuspendedAvoidsEstablishingTunUntilResumed() = runBlocking {
        val harness = Harness(
            runSessionImpl = { _, _ ->
                publishStatus(VpnStatus(Phase.CONNECTED))
                awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.tracker.properties(101, cellular, cellularDns)
        harness.drain()

        assertEquals(0, harness.attempts)
        assertTrue(harness.waits.isEmpty())
        assertEquals(VpnStatus(Phase.CONNECTING, failed = false), harness.control.status.value)
        assertTrue(harness.statusEvents.none { it.phase == Phase.RECOVERING || it.failed })
        assertEquals(emptyList<InetAddress>(), harness.dnsUpdates.last())

        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        assertEquals(1, harness.attemptStarted.receive())
        harness.drain()

        assertEquals(VpnStatus(Phase.CONNECTING), harness.statusEvents.first())
        assertEquals(VpnStatus(Phase.CONNECTED), harness.control.status.value)
        assertTrue(harness.waits.isEmpty())
        assertEquals(cellularDns, harness.dnsUpdates.last())
        job.cancelAndJoin()
    }

    @Test
    fun suspendedThenLostStaysRecoveringWithoutRebuildsAndRecoversOnNewNetwork() = runBlocking {
        val harness = Harness(
            runSessionImpl = { _, _ ->
                publishStatus(VpnStatus(Phase.CONNECTED))
                awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.tracker.properties(101, cellular, cellularDns)
        assertEquals(1, harness.attemptStarted.receive())
        harness.drain()

        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.drain()
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), harness.control.status.value)

        harness.tracker.lost(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.drain()
        assertEquals(1, harness.attempts)
        assertTrue(harness.waits.isEmpty())
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), harness.control.status.value)

        harness.tracker.available(102)
        harness.tracker.capabilities(102, Transport.OTHER, suspended = false)
        harness.tracker.properties(102, cellularUpdated, updatedDns)
        assertEquals(2, harness.attemptStarted.receive())
        harness.drain()

        assertEquals(102, harness.sessionNetworks.last().network)
        assertEquals(VpnStatus(Phase.CONNECTED), harness.control.status.value)
        assertTrue(harness.waits.isEmpty())
        assertEquals(updatedDns, harness.dnsUpdates.last())
        job.cancelAndJoin()
    }

    @Test
    fun suspendedCellularSwitchesImmediatelyToWifi() = runBlocking {
        val harness = Harness(
            runSessionImpl = { _, _ ->
                publishStatus(VpnStatus(Phase.CONNECTED))
                awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.tracker.properties(101, cellular, cellularDns)
        assertEquals(1, harness.attemptStarted.receive())
        harness.drain()

        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.drain()
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), harness.control.status.value)

        harness.tracker.available(105)
        harness.tracker.capabilities(105, Transport.WIFI, suspended = false)
        harness.tracker.properties(105, wifi, wifiDns)
        assertEquals(2, harness.attemptStarted.receive())
        harness.drain()

        assertEquals(105, harness.sessionNetworks.last().network)
        assertTrue(harness.sessionNetworks.last().wifi)
        assertFalse(harness.sessionNetworks.last().suspended)
        assertEquals(VpnStatus(Phase.CONNECTED), harness.control.status.value)
        assertTrue(harness.waits.isEmpty())
        assertEquals(wifiDns, harness.dnsUpdates.last())
        job.cancelAndJoin()
    }

    @Test
    fun userDisconnectWhileSuspendedCancelsCleanly() = runBlocking {
        val harness = Harness(
            runSessionImpl = { _, _ ->
                publishStatus(VpnStatus(Phase.CONNECTED))
                awaitCancellation()
            },
        )
        val job = harness.launchIn(this)
        harness.tracker.available(101)
        harness.tracker.capabilities(101, Transport.OTHER, suspended = false)
        harness.tracker.properties(101, cellular, cellularDns)
        assertEquals(1, harness.attemptStarted.receive())
        harness.drain()

        harness.tracker.capabilities(101, Transport.OTHER, suspended = true)
        harness.drain()
        assertEquals(VpnStatus(Phase.RECOVERING, failed = false), harness.control.status.value)

        val disconnectGen = harness.control.beginDisconnect()
        job.cancelAndJoin()
        assertTrue(harness.control.finishStopIfCurrent(disconnectGen, failed = false))

        assertEquals(1, harness.attempts)
        assertTrue(harness.waits.isEmpty())
        assertEquals(VpnStatus(Phase.OFF, failed = false), harness.control.status.value)
    }

    private companion object {
        const val HEALTHY_RESET_NANOS = 10_000_000_000L
        fun ip(s: String): InetAddress = InetAddress.getByName(s)
    }
}
