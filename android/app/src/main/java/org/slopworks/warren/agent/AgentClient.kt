package org.slopworks.warren.agent

import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.delay
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.suspendCancellableCoroutine
import org.slopworks.warren.BuildConfig
import org.slopworks.warren.diag.DiagnosticsLog
import org.slopworks.warren.vpn.WireGuard
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

internal enum class AgentFailure { TOKEN, NETWORK, PROTOCOL, SERVER_UPGRADE, REVOKED }
internal class AgentException(val failure: AgentFailure) : IOException()

internal data class Reply(val status: Int, val body: String, val routePageHeader: String? = null) {
    fun config(): AgentConfig {
        val fields = routePageHeader?.split(' ')?.let { parts ->
            require(parts.size == 3 && parts[0].toULongOrNull() != null && parts[2] in setOf("start", "end"))
            "version=${parts[0]}\nroute_peers=2\nroute_revision=${parts[1]}\nroute_next=${parts[2]}\n"
        }.orEmpty()
        return AgentConfig.parse(Pairs.parse(body + fields))
    }
}

internal const val MAX_RESPONSE = 256 * 1024
internal const val CONTROL_CONNECT_TIMEOUT_MS = 8_000
internal const val CONTROL_READ_MARGIN_SECS = 10

internal object AgentClient {
    private val name = Build.MODEL.orEmpty().filterNot(Char::isISOControl).take(64).ifBlank { "Android device" }
    private val os = "android-${Build.SUPPORTED_ABIS?.firstOrNull() ?: "unknown"}"

    fun prepareEnrollment(data: Enrollment): PendingEnrollment {
        val pair = WireGuard.keyPair() ?: throw AgentException(AgentFailure.PROTOCOL)
        val request = Registration.request(data.token, pair.substring(64).unhex(), name, os, BuildConfig.VERSION_NAME)
        return PendingEnrollment(data.server.toASCIIString(), pair.substring(0, 64), data.token, request)
    }

    suspend fun enroll(pending: PendingEnrollment): Profile = runInterruptible(Dispatchers.IO) {
        val startNanos = System.nanoTime()
        val host = URI(pending.server).host
        DiagnosticsLog.i("AgentClient") { "enroll POST http://$host:80/agent/v1/register-resumable" }
        try {
            val request = pending.request
            val conn = URL("http", host, 80, "/agent/v1/register-resumable")
                .openConnection(Proxy.NO_PROXY) as HttpURLConnection
            val reply = try {
                conn.instanceFollowRedirects = false
                conn.connectTimeout = 8000
                conn.readTimeout = 10000
                conn.requestMethod = "POST"
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "text/plain; charset=utf-8")
                val body = request.body.toByteArray(Charsets.UTF_8)
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
                val status = conn.responseCode
                Reply(status, if (status == 200) conn.inputStream.use { it.readAgentBody() } else "")
            } finally {
                conn.disconnect()
            }
            val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L
            DiagnosticsLog.i("AgentClient") { "enroll reply status=${reply.status} bodyBytes=${reply.body.length} elapsedMs=$elapsedMs" }
            if (reply.status in setOf(404, 308)) throw AgentException(AgentFailure.SERVER_UPGRADE)
            if (reply.status in setOf(403, 409, 410)) throw AgentException(AgentFailure.TOKEN)
            if (reply.status != 200) throw AgentException(AgentFailure.PROTOCOL)
            val fields = Pairs.parse(reply.body)
            if (!Registration.verifyReceipt(pending.token, request, fields)) throw AgentException(AgentFailure.PROTOCOL)
            Profile(pending.server, pending.privateKey, AgentConfig.parse(fields))
        } catch (e: AgentException) {
            DiagnosticsLog.w("AgentClient") { "enroll failed: ${e.failure}" }
            throw e
        } catch (e: IOException) {
            DiagnosticsLog.w("AgentClient", e) { "enroll network error" }
            throw AgentException(AgentFailure.NETWORK)
        } catch (e: RuntimeException) {
            DiagnosticsLog.w("AgentClient", e) { "enroll protocol error" }
            throw AgentException(AgentFailure.PROTOCOL)
        }
    }

    suspend fun poll(
        config: AgentConfig,
        wait: Int,
        lan: List<Prefix>,
        port: Int,
        session: String,
        readMarginSecs: Int = CONTROL_READ_MARGIN_SECS,
        onForbidden: () -> Unit,
    ): AgentConfig? {
        val lanReport = if (lan.isNotEmpty() && port > 0) "&mesh=2&port=$port&lan=${encode(lan.joinToString(","))}" else ""
        val path = "/agent/v1/config?v=${config.version}&wait=$wait&agent=${BuildConfig.VERSION_NAME}" +
            "&hostname=${encode(name)}&os=${encode(os)}&route_peers=1&route_pages=true&e2ee=1&subnets=1&dns=1&exit_nodes=1&wan=1&session=$session&direct_port=$port$lanReport"
        val reply = exchange(config, path, wait, readMarginSecs)
        return when (reply.status) {
            200 -> reply.config().also {
                check(it.deviceId == config.deviceId)
                if (config.requiresEncryption && it.relay == null) throw AgentException(AgentFailure.PROTOCOL)
            }
            204, 304 -> null
            403 -> { onForbidden(); throw AgentException(AgentFailure.REVOKED) }
            else -> throw AgentException(AgentFailure.PROTOCOL)
        }
    }

    suspend fun routePeers(config: AgentConfig): List<RoutePeer>? = try {
        config.collectRoutePeers { path -> routePage(config, path) }
    } catch (_: IllegalArgumentException) {
        throw AgentException(AgentFailure.PROTOCOL)
    } catch (_: NoSuchElementException) {
        throw AgentException(AgentFailure.PROTOCOL)
    }

    private suspend fun routePage(config: AgentConfig, path: String): Reply {
        var backoff = 1000L
        while (true) {
            try {
                return exchange(config, path, wait = 0)
            } catch (e: IOException) {
                DiagnosticsLog.w("AgentClient", e) { "routePage $path failed; retrying in ${backoff}ms" }
                delay(backoff)
                backoff = (backoff * 2).coerceAtMost(5000L)
            }
        }
    }

    private suspend fun exchange(
        config: AgentConfig,
        path: String,
        wait: Int,
        readMarginSecs: Int = CONTROL_READ_MARGIN_SECS,
    ): Reply = suspendCancellableCoroutine { continuation ->
        val socket = Socket(Proxy.NO_PROXY)
        continuation.invokeOnCancellation { runCatching { socket.close() } }
        Dispatchers.IO.asExecutor().execute {
            val startNanos = System.nanoTime()
            try {
                val response = socket.use {
                    val readTimeoutMs = (wait + readMarginSecs).coerceAtLeast(1) * 1000L
                    it.soTimeout = readTimeoutMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                    it.bind(InetSocketAddress(config.address.ip.inet(), 0))
                    it.connect(InetSocketAddress(Ipv4.parse(config.control.host).inet(), config.control.port), CONTROL_CONNECT_TIMEOUT_MS)
                    val connectMs = (System.nanoTime() - startNanos) / 1_000_000L
                    val deadlineNanos = System.nanoTime() + readTimeoutMs * 1_000_000L
                    it.getOutputStream().write("GET $path HTTP/1.0\r\nHost: ${config.control}\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    val input = BufferedInputStream(it.getInputStream())
                    it.applyRemainingTimeout(deadlineNanos)
                    val status = input.line().split(' ').getOrNull(1)?.toIntOrNull()
                        ?: throw AgentException(AgentFailure.PROTOCOL)
                    // Recognize revocation immediately on the status line.
                    if (status == 403) {
                        DiagnosticsLog.w("AgentClient") { "control exchange status=403 (revoked) connectMs=$connectMs" }
                        return@use Reply(403, "")
                    }
                    it.applyRemainingTimeout(deadlineNanos)
                    var header = input.line()
                    var count = 0
                    var length: Int? = null
                    var routePageHeader: String? = null
                    while (header.isNotEmpty()) {
                        if (++count > 64 || header.startsWith("transfer-encoding:", ignoreCase = true)) {
                            throw AgentException(AgentFailure.PROTOCOL)
                        }
                        if (header.startsWith("content-length:", ignoreCase = true)) {
                            length = header.substringAfter(':').trim().toIntOrNull()
                                ?: throw AgentException(AgentFailure.PROTOCOL)
                        }
                        if (header.startsWith("warren-route-page:", ignoreCase = true)) {
                            if (routePageHeader != null) throw AgentException(AgentFailure.PROTOCOL)
                            routePageHeader = header.substringAfter(':').trim()
                        }
                        it.applyRemainingTimeout(deadlineNanos)
                        header = input.line()
                    }
                    val body = if (status == 200) input.readAgentBody(length) { it.applyRemainingTimeout(deadlineNanos) } else ""
                    val totalMs = (System.nanoTime() - startNanos) / 1_000_000L
                    DiagnosticsLog.d("AgentClient") {
                        "control ${path.substringBefore('?')} status=$status wait=$wait " +
                            "connectMs=$connectMs totalMs=$totalMs bytes=${body.length}"
                    }
                    Reply(status, body, routePageHeader)
                }
                continuation.resume(response)
            } catch (e: Exception) {
                val totalMs = (System.nanoTime() - startNanos) / 1_000_000L
                DiagnosticsLog.w("AgentClient", e) {
                    "control ${path.substringBefore('?')} failed wait=$wait totalMs=$totalMs target=${config.control}"
                }
                continuation.resumeWithException(e)
            }
        }
    }

    private fun Socket.applyRemainingTimeout(deadlineNanos: Long) {
        val remainingMs = (deadlineNanos - System.nanoTime()) / 1_000_000L
        if (remainingMs <= 0L) throw SocketTimeoutException("Control request deadline exceeded")
        soTimeout = remainingMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    private fun encode(text: String) = URLEncoder.encode(text, Charsets.UTF_8.name())

    private fun InputStream.line(): String = buildString {
        repeat(8192) {
            when (val next = read()) {
                -1 -> throw IOException()
                10 -> return@buildString
                13 -> Unit
                else -> append(next.toChar())
            }
        }
        throw AgentException(AgentFailure.PROTOCOL)
    }

    private fun InputStream.readAgentBody(length: Int? = null, beforeRead: () -> Unit = {}): String =
        readBoundedUtf8(MAX_RESPONSE, exactLength = length, beforeRead = beforeRead) {
            throw AgentException(AgentFailure.PROTOCOL)
        }
}
