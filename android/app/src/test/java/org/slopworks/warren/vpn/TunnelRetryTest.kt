package org.slopworks.warren.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.slopworks.warren.TEST_RELAY_SESSION
import org.slopworks.warren.agent.AgentClient
import org.slopworks.warren.agent.AgentException
import org.slopworks.warren.agent.AgentFailure
import org.slopworks.warren.agent.Profile
import org.slopworks.warren.loopbackConfig
import org.slopworks.warren.loopbackServer
import org.slopworks.warren.readRequestLine
import org.slopworks.warren.writeHttp

class TunnelRetryTest {
    @Test
    fun forbiddenPollWithdrawsAndRetriesSameProfileUntilAuthorizedOrDisconnected() = runBlocking {
        loopbackServer(1).use { server ->
            val profile = Profile("https://hub.example", "a".repeat(64), loopbackConfig(server.localPort))
            val replies = async(Dispatchers.IO) {
                listOf("403 Forbidden", "403 Forbidden", "304 Not Modified", "403 Forbidden").map { status ->
                    server.accept().use { socket ->
                        val first = socket.readRequestLine()
                        socket.writeHttp(status)
                        socket.inetAddress.hostAddress to first
                    }
                }
            }
            var desired = true
            var forwarding = true
            var withdrawn = 0
            val usedProfiles = mutableListOf<Profile>()
            val waits = mutableListOf<Long>()
            retryTunnel(
                desired = { desired },
                attempt = {
                    usedProfiles.add(profile)
                    try {
                        AgentClient.poll(profile.config, 0, emptyList(), 0, TEST_RELAY_SESSION) {
                            forwarding = false
                            withdrawn++
                        }
                    } catch (e: Exception) {
                        if (e !is AgentException || e.failure != AgentFailure.REVOKED) throw AssertionError(e)
                        throw e
                    }
                    forwarding = true
                },
                canRetry = { assertFalse(forwarding); assertTrue(desired); true },
                wait = {
                    waits.add(it)
                    assertEquals(waits.size == 3, forwarding)
                    if (waits.size == 4) desired = false
                },
            )
            assertEquals(3, withdrawn)
            assertEquals(listOf(1000L, 2000L, 1000L, 1000L), waits)
            assertEquals(4, usedProfiles.size)
            usedProfiles.forEach { assertSame(profile, it) }
            val (source, request) = replies.await().distinct().single()
            assertEquals("127.0.0.1", source)
            assertTrue(request.startsWith("GET /agent/v1/config?v=42&"))
        }
    }

    @Test
    fun alternativeEndpointsFailOverWithoutBackoffAndHealthySessionsResetBackoff() = runBlocking {
        var desired = true
        var attempts = 0
        val waits = mutableListOf<Long>()
        retryTunnel(
            desired = { desired },
            attempt = { attempts++; throw java.io.IOException("transient failure #$attempts") },
            canRetry = { true },
            wait = { waits.add(it); if (waits.size == 4) desired = false },
            hasAlternative = { attempts == 1 },
            shouldResetBackoff = { attempts == 4 },
        )
        assertEquals(5, attempts)
        assertEquals(listOf(1000L, 2000L, 1000L, 2000L), waits)
    }

    @Test
    fun truncatedAndMalformed403ResponsesStillRevokeImmediately() = runBlocking {
        loopbackServer().use { server ->
            val config = loopbackConfig(server.localPort)
            val rawReplies = listOf("HTTP/1.0 403 Forbidden\r\n", "HTTP/1.0 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n")
            val responder = async(Dispatchers.IO) {
                for (raw in rawReplies) {
                    server.accept().use { socket ->
                        socket.readRequestLine()
                        socket.getOutputStream().write(raw.toByteArray())
                    }
                }
            }
            var revokedCallbacks = 0
            repeat(rawReplies.size) {
                val caught = runCatching { AgentClient.poll(config, 0, emptyList(), 0, TEST_RELAY_SESSION) { revokedCallbacks++ } }.exceptionOrNull()
                assertTrue("Expected REVOKED AgentException, got $caught", caught is AgentException && caught.failure == AgentFailure.REVOKED)
            }
            assertEquals(rawReplies.size, revokedCallbacks)
            responder.await()
        }
    }

    @Test
    fun malformedHttpHeadersClassifyAsProtocolErrorAndTrickleEnforcesDeadline() = runBlocking {
        loopbackServer().use { server ->
            val config = loopbackConfig(server.localPort)
            val responder = async(Dispatchers.IO) {
                server.accept().use { socket ->
                    socket.readRequestLine()
                    socket.getOutputStream().write("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".toByteArray())
                }
                server.accept().use { socket ->
                    socket.readRequestLine()
                    val out = socket.getOutputStream()
                    out.write("HTTP/1.0 200 OK\r\nContent-Length: 100\r\n\r\n".toByteArray())
                    out.flush()
                    runCatching {
                        repeat(10) { Thread.sleep(200); out.write('a'.code); out.flush() }
                    }
                }
            }
            val protoErr = runCatching { AgentClient.poll(config, 0, emptyList(), 0, TEST_RELAY_SESSION) {} }.exceptionOrNull()
            assertTrue("Expected PROTOCOL AgentException, got $protoErr", protoErr is AgentException && protoErr.failure == AgentFailure.PROTOCOL)
            val timeoutErr = runCatching { AgentClient.poll(config, 0, emptyList(), 0, TEST_RELAY_SESSION, readMarginSecs = 1) {} }.exceptionOrNull()
            assertTrue("Expected SocketTimeoutException, got $timeoutErr", timeoutErr is java.net.SocketTimeoutException)
            responder.await()
            Unit
        }
    }
}
