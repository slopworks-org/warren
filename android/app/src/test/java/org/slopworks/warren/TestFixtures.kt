package org.slopworks.warren

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.slopworks.warren.agent.AgentConfig
import org.slopworks.warren.agent.Endpoint
import org.slopworks.warren.agent.Pairs
import org.slopworks.warren.agent.Peer
import org.slopworks.warren.agent.Prefix
import org.slopworks.warren.agent.RelayConfig
import org.slopworks.warren.agent.RoutePage
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64

internal const val TEST_RELAY_SESSION = "0123456789abcdef0123456789abcdef"

internal const val BASE_CONFIG_WIRE =
    "version=42\ndevice_id=3\nname=Android\naddress=10.77.0.3/16\ncontrol=10.77.0.1:7180\n" +
        "peer=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= hub.example:51820 10.77.0.0/16 25\n"

internal fun base64Key(fill: Int): String = Base64.getEncoder().encodeToString(ByteArray(32) { fill.toByte() })

internal fun parseTestConfig(extra: String = "", prefix: String = BASE_CONFIG_WIRE): AgentConfig =
    AgentConfig.parse(Pairs.parse(prefix + extra))

internal fun loopbackServer(backlog: Int = 4): ServerSocket =
    ServerSocket(0, backlog, InetAddress.getByName("127.0.0.1")).apply { soTimeout = 5000 }

internal fun Socket.readRequestLine(assertLoopback: Boolean = false): String {
    soTimeout = 5000
    if (assertLoopback) assertEquals("127.0.0.1", inetAddress.hostAddress)
    val reader = getInputStream().bufferedReader()
    val first = reader.readLine()
    while (!reader.readLine().isNullOrEmpty()) { /* consume headers */ }
    return first
}

internal fun Socket.readRequestPath(assertLoopback: Boolean = false): String =
    readRequestLine(assertLoopback).split(' ')[1]

internal fun Socket.writeHttp(status: String, body: String = "") {
    getOutputStream().write("HTTP/1.0 $status\r\nContent-Length: ${body.length}\r\n\r\n$body".toByteArray())
}

internal fun ServerSocket.replyOnce(expectedPathPrefix: String, status: String, body: String = "") {
    accept().use { socket ->
        assertTrue(socket.readRequestPath().startsWith(expectedPathPrefix))
        socket.writeHttp(status, body)
    }
}

internal fun loopbackConfig(
    port: Int,
    version: ULong = 42u,
    routePage: RoutePage? = null,
    relay: RelayConfig? = null,
) = AgentConfig(
    wire = "", version = version, deviceId = 7u, name = "Android",
    address = Prefix.parse("127.0.0.1/8"), control = Endpoint("127.0.0.1", port),
    hub = Peer("hub-key", Endpoint("hub.example", 51820), listOf(Prefix.parse("127.0.0.0/8")), 25),
    routePage = routePage, relay = relay,
)
