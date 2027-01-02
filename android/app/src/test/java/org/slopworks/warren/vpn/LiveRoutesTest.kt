package org.slopworks.warren.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.TEST_RELAY_SESSION
import org.slopworks.warren.agent.AgentClient
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.EncryptedPeer
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.ExternalRoute
import org.slopworks.warren.agent.Ipv4
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.agent.RelayConfig
import org.slopworks.warren.agent.RoutePage
import org.slopworks.warren.agent.RoutePeer
import org.slopworks.warren.loopbackConfig
import org.slopworks.warren.loopbackServer
import org.slopworks.warren.readRequestPath
import org.slopworks.warren.writeHttp
import java.net.ServerSocket

class LiveRoutesTest {
    @Test
    fun consecutiveUnchangedCellularPollsRenewBeforeThePreviousLeaseExpires() = runBlocking {
        val poll = PeerPoll.NO_LAN
        loopbackServer().use { server ->
            val config = config(server, revision)
            val replies = async(Dispatchers.IO) {
                repeat(4) {
                    server.accept().use { socket ->
                        val path = socket.readRequestPath(assertLoopback = true)
                        assertTrue(path.contains("&wait=${poll.waitSeconds}&") &&
                            path.contains("&route_pages=true&") && path.contains("&session=$TEST_RELAY_SESSION&") &&
                            !path.contains("e2ee=") && !path.contains("subnets=") && !path.contains("dns=") &&
                            !path.contains("exit_nodes=") && !path.contains("wan=") &&
                            !path.contains("mesh=") && !path.contains("route_peers=1"))
                        socket.writeHttp("304 Not Modified")
                    }
                }
            }
            var now = 2_000_000_000L
            var deadline = requireNotNull(poll.renewedDeadline(1_000_000_000L, now))
            repeat(4) {
                val start = now
                val wait = poll.waitWithinLease(start, deadline)
                assertEquals(50, wait)
                assertNull(AgentClient.poll(config, wait, emptyList(), 51820, TEST_RELAY_SESSION) {})
                now += (poll.waitSeconds + 2) * 1_000_000_000L
                assertTrue("peer traffic must remain authorized throughout the poll", now < deadline)
                val renewed = requireNotNull(poll.renewedDeadline(start, now))
                assertTrue(renewed > deadline)
                deadline = renewed
            }
            assertEquals(0, poll.waitWithinLease(deadline - 51_000_000_000L, deadline))
            assertEquals(0, poll.waitWithinLease(deadline - 1_000_000_000L, deadline))
            assertNull(poll.renewedDeadline(now, now + 120_000_000_000L))
            replies.await()
        }
    }

    @Test
    fun directoryDenialRetiresPendingPollBeforeBackoffAndPreservesIntentUntilStop() = runBlocking {
        loopbackServer().use { server ->
            val profile = Profile("https://hub.example", "f".repeat(64), config(server, revision, next = null))
            val staleStarted = Channel<Unit>()
            val replies = async(Dispatchers.IO) {
                repeat(2) {
                    server.accept().use { socket ->
                        assertTrue(socket.readRequestPath(assertLoopback = true).startsWith("/agent/v1/config?v=42&wait=0&"))
                        socket.writeHttp("304 Not Modified")
                    }
                    server.accept().use { stale ->
                        assertEquals(path(staleRevision), stale.readRequestPath(assertLoopback = true))
                        staleStarted.send(Unit)
                        server.accept().use { first ->
                            server.accept().use { second ->
                                val requests = listOf(first, second).associateBy { it.readRequestPath(assertLoopback = true) }
                                val pending = requests.entries.single { it.key.startsWith("/agent/v1/config?v=42&wait=50&") }.value
                                requests.getValue(path(revision)).writeHttp("403 Forbidden")
                                assertEquals(-1, pending.getInputStream().read())
                                assertEquals(-1, stale.getInputStream().read())
                                runCatching { stale.writeHttp("200 OK", pageBody(staleRevision, "obsolete")) }
                            }
                        }
                    }
                }
            }
            var desired = true
            var forwarding = false
            var lanAuthorized = false
            val statuses = mutableListOf<VpnStatus>()
            val waits = mutableListOf<Long>()
            val usedProfiles = mutableListOf<Profile>()
            var retired = 0
            val backoffStarted = CompletableDeferred<Unit>()
            val recovery = VpnStatus(Phase.RECOVERING, failed = true)
            val worker = launch {
                retryTunnel(
                    desired = { desired },
                    attempt = {
                        usedProfiles.add(profile)
                        try {
                            withLiveRoutes(true, { setOf("127.0.0.3") }, statuses::add, disableForwarding = {
                                forwarding = false
                                lanAuthorized = false
                            }) {
                                val current = profile.config
                                assertNull(AgentClient.poll(current, 0, emptyList(), 0, TEST_RELAY_SESSION, onForbidden = ::revoke))
                                forwarding = true
                                lanAuthorized = true
                                update(current)
                                assertTrue(statuses.last().peers!!.single().direct)
                                update(config(server, staleRevision))
                                staleStarted.receive()
                                update(config(server, revision))
                                try {
                                    AgentClient.poll(current, 50, emptyList(), 0, TEST_RELAY_SESSION, onForbidden = ::revoke)
                                    throw AssertionError("a pending poll survived directory denial")
                                } finally {
                                    assertFalse(forwarding)
                                    assertFalse(lanAuthorized)
                                    assertFalse(ready)
                                    assertEquals(recovery, statuses.last())
                                }
                            }
                        } catch (e: AgentException) {
                            assertEquals(AgentFailure.REVOKED, e.failure)
                            retired++
                            throw e
                        }
                    },
                    canRetry = { true },
                    wait = {
                        waits.add(it)
                        assertEquals(waits.size, retired)
                        assertTrue(desired)
                        assertEquals(recovery, statuses.last())
                        if (waits.size == 2) {
                            backoffStarted.complete(Unit)
                            awaitCancellation()
                        }
                    },
                )
            }
            withTimeout(12_000) { backoffStarted.await() }
            desired = false
            worker.cancelAndJoin()
            replies.await()
            assertEquals(listOf(1000L, 2000L), waits)
            assertEquals(2, usedProfiles.size)
            usedProfiles.forEach { assertSame(profile, it) }
            assertEquals(2, statuses.count { it == recovery })
            assertEquals(recovery, statuses.last())
            assertTrue(statuses.flatMap { it.peers.orEmpty() }.none { it.name == "obsolete" })
        }
    }

    @Test
    fun directoryConflictRetriesWithoutWithdrawingHealthyForwarding() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision)
            val replies = async(Dispatchers.IO) {
                for ((expected, status, body) in listOf(
                    Triple("/agent/v1/config?v=42&wait=0&", "304 Not Modified", ""),
                    Triple(path(revision), "409 Conflict", ""),
                    Triple(path(revision), "200 OK", pageBody(revision, "fresh")),
                    Triple("/agent/v1/config?v=42&wait=0&", "304 Not Modified", ""),
                )) {
                    server.accept().use { socket ->
                        assertTrue(socket.readRequestPath(assertLoopback = true).startsWith(expected))
                        socket.writeHttp(status, body)
                    }
                }
            }
            val statuses = mutableListOf<VpnStatus>()
            val loaded = CompletableDeferred<Unit>()
            withLiveRoutes(true, { setOf("127.0.0.3") }, publish = {
                statuses.add(it)
                if (it.peers != null) loaded.complete(Unit)
            }, disableForwarding = { throw AssertionError("conflict withdrew forwarding") }) {
                assertNull(AgentClient.poll(current, 0, emptyList(), 0, TEST_RELAY_SESSION, onForbidden = ::revoke))
                update(current)
                withTimeout(5000) { loaded.await() }
                assertNull(AgentClient.poll(current, 0, emptyList(), 0, TEST_RELAY_SESSION, onForbidden = ::revoke))
                assertTrue(ready)
            }
            replies.await()
            assertEquals(VpnStatus(Phase.CONNECTED, routesLoading = true), statuses.first())
            assertTrue(statuses.all { it.phase == Phase.CONNECTED })
            assertEquals(listOf("cached", "fresh"), statuses.last().peers!!.map(PeerPath::name))
            assertTrue(statuses.last().peers!!.first().direct)
        }
    }

    @Test
    fun truncatedAndMalformed403OnRouteDirectoryStillRevoke() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision)
            val rawReplies = listOf("HTTP/1.0 403 Forbidden\r\n", "HTTP/1.0 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n")
            val replies = async(Dispatchers.IO) {
                for (raw in rawReplies) {
                    server.accept().use { socket ->
                        assertEquals(path(revision), socket.readRequestPath(assertLoopback = true))
                        socket.getOutputStream().write(raw.toByteArray())
                    }
                }
            }
            repeat(rawReplies.size) {
                val caught = runCatching { AgentClient.routePeers(current) }.exceptionOrNull()
                assertTrue("Expected REVOKED AgentException, got $caught", caught is AgentException && caught.failure == AgentFailure.REVOKED)
            }
            replies.await()
        }
    }

    @Test
    fun updateDuringRouteLoadingPreservesInFlightFetchAndAppliesLatestExternalRoutesAndDns() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision)
            val fetchStarted = CompletableDeferred<Unit>()
            val releaseFetch = CompletableDeferred<Unit>()
            var fetchCount = 0
            val replies = async(Dispatchers.IO) {
                server.accept().use { socket ->
                    fetchCount++
                    assertEquals(path(revision), socket.readRequestPath(assertLoopback = true))
                    fetchStarted.complete(Unit)
                    releaseFetch.await()
                    socket.writeHttp("200 OK", pageBody(revision, "fresh"))
                }
            }
            val statuses = mutableListOf<VpnStatus>()
            val loaded = CompletableDeferred<Unit>()
            val extRoute = ExternalRoute(Ipv4.parse("127.0.0.3"), Prefix.parse("10.50.0.0/16"), "Lab")
            val activeResolved = listOf(ResolvedExternalRoute(extRoute, ExternalRouteStatus.ACTIVE))
            val optedOutResolved = listOf(ResolvedExternalRoute(extRoute, ExternalRouteStatus.OPTED_OUT))
            val dnsOn = DnsSnapshot(domain = "warren.internal", active = true)
            val dnsOff = DnsSnapshot(domain = "warren.internal", active = false)

            withLiveRoutes(true, { setOf("127.0.0.3") }, publish = {
                statuses.add(it)
                if (it.peers != null) loaded.complete(Unit)
            }, disableForwarding = { throw AssertionError("unexpected revoke") }) {
                update(current, activeResolved, dnsOn)
                withTimeout(5000) { fetchStarted.await() }
                assertFalse(ready)
                // Preference toggles while routesLoading is true update latest state without restarting fetch.
                update(current, optedOutResolved, dnsOff)
                assertEquals(VpnStatus(Phase.CONNECTED, dns = dnsOff, routesLoading = true), statuses.last())
                releaseFetch.complete(Unit)
                withTimeout(5000) { loaded.await() }
                assertTrue(ready)
            }
            replies.await()
            assertEquals(1, fetchCount)
            val finalStatus = statuses.last()
            assertEquals(dnsOff, finalStatus.dns)
            assertEquals(listOf(ExternalRouteStatus.OPTED_OUT), finalStatus.externalRoutes.map(ExternalRoutePath::status))
            assertEquals(listOf("cached", "fresh"), finalStatus.peers!!.map(PeerPath::name))
        }
    }

    @Test
    fun unobservedLiveRoutesSkipsTickerPollingWhileStillPublishingUpdates() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision, next = null)
            val observePaths = MutableStateFlow(false)
            var provenCalls = 0
            var waitCalls = 0
            val statuses = mutableListOf<VpnStatus>()

            withLiveRoutes(
                wifi = true,
                proven = {
                    provenCalls++
                    setOf("127.0.0.3")
                },
                publish = statuses::add,
                disableForwarding = { throw AssertionError("unexpected revoke") },
                observePaths = observePaths,
                wait = { waitCalls++ },
            ) {
                repeat(3) { yield() }
                assertEquals(0, waitCalls)
                assertEquals(0, provenCalls)
                assertTrue(statuses.isEmpty())

                update(current)
                assertEquals(1, statuses.size)
                assertTrue(statuses.single().peers!!.single().direct)
                assertEquals(1, provenCalls)
                assertEquals(0, waitCalls)

                repeat(5) { yield() }
                assertEquals(1, statuses.size)
                assertEquals(1, provenCalls)
                assertEquals(0, waitCalls)
            }
        }
    }

    @Test
    fun observerResumeTicksImmediatelyAndPauseCancelsPendingWait() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision, next = null)
            val observePaths = MutableStateFlow(false)
            var currentProven = emptySet<String>()
            var provenCalls = 0
            val statuses = mutableListOf<VpnStatus>()
            val events = mutableListOf<String>()
            val waitStarted = Channel<Long>(Channel.UNLIMITED)
            val releaseWait = Channel<Unit>(Channel.UNLIMITED)
            val waitCancelled = CompletableDeferred<Unit>()

            withLiveRoutes(
                wifi = true,
                proven = {
                    provenCalls++
                    events.add("proven")
                    currentProven
                },
                publish = { status ->
                    statuses.add(status)
                    events.add("publish:${status.peers?.singleOrNull()?.direct}")
                },
                disableForwarding = { throw AssertionError("unexpected revoke") },
                observePaths = observePaths,
                wait = { ms ->
                    events.add("wait:$ms")
                    waitStarted.send(ms)
                    try {
                        releaseWait.receive()
                    } catch (e: CancellationException) {
                        waitCancelled.complete(Unit)
                        throw e
                    }
                },
            ) {
                update(current)
                assertEquals(1, statuses.size)
                assertFalse(statuses.single().peers!!.single().direct)

                // Proven changes while paused must not be observed until an observer attaches.
                currentProven = setOf("127.0.0.3")
                repeat(3) { yield() }
                assertEquals(1, provenCalls)
                assertEquals(1, statuses.size)
                assertTrue(waitStarted.tryReceive().isFailure)

                // Resuming triggers an immediate tick reflecting the change before the first wait(1_000L).
                events.clear()
                observePaths.value = true
                val firstWait = withTimeout(2_000) { waitStarted.receive() }
                assertEquals(1_000L, firstWait)
                assertEquals(listOf("proven", "publish:true", "wait:1000"), events)
                assertTrue(statuses.last().peers!!.single().direct)

                // Releasing the wait triggers another tick; unchanged proven does not republish.
                events.clear()
                releaseWait.send(Unit)
                val secondWait = withTimeout(2_000) { waitStarted.receive() }
                assertEquals(1_000L, secondWait)
                assertEquals(listOf("proven", "wait:1000"), events)
                assertEquals(2, statuses.size)

                // Pausing cancels the pending wait and stops all further polling.
                val provenBeforePause = provenCalls
                val statusesBeforePause = statuses.size
                observePaths.value = false
                withTimeout(2_000) { waitCancelled.await() }
                repeat(5) { yield() }
                assertEquals(provenBeforePause, provenCalls)
                assertEquals(statusesBeforePause, statuses.size)
                assertTrue(waitStarted.tryReceive().isFailure)
            }
        }
    }

    @Test
    fun observedLiveRoutesWithUnchangedProvenSkipsDuplicatePublishesAcrossTicks() = runBlocking {
        loopbackServer().use { server ->
            val current = config(server, revision, next = null)
            val observePaths = MutableStateFlow(false)
            val ticksDone = CompletableDeferred<Unit>()
            val waitDurations = mutableListOf<Long>()
            var provenCalls = 0
            val statuses = mutableListOf<VpnStatus>()
            val targetTicks = 300

            withLiveRoutes(
                wifi = true,
                proven = {
                    provenCalls++
                    setOf("127.0.0.3")
                },
                publish = statuses::add,
                disableForwarding = { throw AssertionError("unexpected revoke") },
                observePaths = observePaths,
                wait = { ms ->
                    waitDurations.add(ms)
                    if (waitDurations.size >= targetTicks) {
                        ticksDone.complete(Unit)
                        awaitCancellation()
                    }
                },
            ) {
                update(current)
                assertEquals(1, statuses.size)
                assertEquals(1, provenCalls)

                observePaths.value = true
                withTimeout(5_000) { ticksDone.await() }

                assertEquals(targetTicks, waitDurations.size)
                assertTrue(waitDurations.all { it == 1_000L })
                assertEquals(1, statuses.size)
                assertEquals(1 + targetTicks, provenCalls)
            }
        }
    }

    private fun config(server: ServerSocket, revision: String, next: String? = "127.0.0.3") = loopbackConfig(
        server.localPort,
        routePage = RoutePage(revision, listOf(RoutePeer("1".repeat(32), Ipv4.parse("127.0.0.3"), "cached")), next),
        relay = RelayConfig(51821, "d".repeat(64), listOf(e2eePeer)),
    )

    private fun path(revision: String) = "/agent/v1/routes?revision=$revision&after=127.0.0.3"
    private fun pageBody(revision: String, name: String) =
        "route_peers=2\nroute_revision=$revision\nroute_next=end\nroute_peer=${"2".repeat(32)} 127.0.0.4 $name\n"

    private companion object {
        val revision = "a".repeat(64)
        val staleRevision = "b".repeat(64)
        val e2eePeer = EncryptedPeer("1".repeat(64), Ipv4.parse("127.0.0.3"), Endpoint("192.168.1.3", 51820), 25)
    }
}
