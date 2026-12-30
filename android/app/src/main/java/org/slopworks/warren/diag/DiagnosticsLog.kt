package org.slopworks.warren.diag

import android.content.Context
import android.os.SystemClock
import android.util.Log
import androidx.core.content.edit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.slopworks.warren.vpn.WireGuard
import java.io.File
import java.io.FileOutputStream
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

internal enum class DiagnosticsError { EXPORT_FAILED, NO_SHARE_APP }

internal data class DiagnosticsState(
    val enabled: Boolean = false,
    val logBytes: Long = 0L,
    val busy: Boolean = false,
    val error: DiagnosticsError? = null,
)

internal class DiagnosticsBusyGate(
    private val stateFlow: MutableStateFlow<DiagnosticsState>,
    private val lock: Any = Any(),
) {
    fun tryBegin(): Boolean = synchronized(lock) {
        if (stateFlow.value.busy) return false
        stateFlow.value = stateFlow.value.copy(busy = true, error = null)
        true
    }

    fun finish(logBytes: Long, error: DiagnosticsError? = null) = synchronized(lock) {
        stateFlow.value = stateFlow.value.copy(logBytes = logBytes, busy = false, error = error)
    }
}

internal object DiagnosticsLog {
    private const val PREFS_NAME = "diagnostics"
    private const val KEY_ENABLED = "verbose_logging"
    private const val DIR_NAME = "diagnostics"
    private const val MAX_QUEUED_LINES = 4096
    private const val MAX_KEPT_EXPORTS = 3

    private val lock = Any()
    private val writer = Executors.newSingleThreadExecutor { r ->
        Thread(r, "warren-diag-log").apply { isDaemon = true }
    }
    private val queued = AtomicInteger(0)
    private val dropped = AtomicLong(0)
    private val exportTimestamp = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC)

    @Volatile private var initialized = false
    @Volatile private var store: RotatingLogStore? = null
    @Volatile var isEnabled: Boolean = false
        private set

    private val _state = MutableStateFlow(DiagnosticsState())
    val state: StateFlow<DiagnosticsState> = _state.asStateFlow()
    private val busyGate = DiagnosticsBusyGate(_state, lock)

    fun init(context: Context) {
        if (initialized) return
        val app = context.applicationContext
        synchronized(lock) {
            if (initialized) return
            val enabled = prefs(app).getBoolean(KEY_ENABLED, false)
            store = RotatingLogStore(File(app.filesDir, DIR_NAME))
            isEnabled = enabled
            _state.value = _state.value.copy(enabled = enabled)
            initialized = true
        }
        if (isEnabled) {
            writer.execute { syncNative(true) }
        }
        refreshSize()
    }

    fun setEnabled(context: Context, enabled: Boolean) {
        init(context)
        val app = context.applicationContext
        val previous = isEnabled
        if (previous == enabled) return

        if (!enabled) {
            isEnabled = false
            prefs(app).edit { putBoolean(KEY_ENABLED, false) }
            updateState { copy(enabled = false, error = null) }
            writer.execute {
                syncNative(false)
                val raw = runCatching { WireGuard.drainLogs()?.decodeToString() }.getOrNull().orEmpty()
                val trailing = buildList {
                    raw.lineSequence().filter { it.isNotBlank() }.forEach {
                        mirrorNativeToLogcat(it)
                        add(it)
                    }
                    add(formatLine('I', "Diagnostics", "Verbose logging disabled"))
                }
                mirrorToLogcat('I', "Diagnostics", "Verbose logging disabled")
                store?.let { currentStore ->
                    runCatching { currentStore.appendLines(trailing) }
                    val bytes = runCatching { currentStore.totalBytes() }.getOrDefault(0L)
                    updateState { copy(logBytes = bytes) }
                }
            }
            return
        }

        prefs(app).edit { putBoolean(KEY_ENABLED, true) }
        isEnabled = true
        updateState { copy(enabled = true, error = null) }
        enqueueFormatted('I', "Diagnostics", "Verbose logging enabled")
        writer.execute {
            syncNative(true)
            recordTelemetrySnapshotNow(app, "enabled")
        }
    }

    fun syncNative(enabled: Boolean = isEnabled) {
        runCatching { WireGuard.setDebugLogging(enabled) }
    }

    inline fun d(tag: String, message: () -> String) {
        if (isEnabled) log('D', tag, message())
    }

    inline fun i(tag: String, message: () -> String) {
        if (isEnabled) log('I', tag, message())
    }

    inline fun w(tag: String, message: () -> String) {
        if (isEnabled) log('W', tag, message())
    }

    inline fun w(tag: String, throwable: Throwable, message: () -> String) {
        if (isEnabled) log('W', tag, "${message()} (${formatThrowable(throwable)})")
    }

    inline fun e(tag: String, message: () -> String) {
        if (isEnabled) log('E', tag, message())
    }

    inline fun e(tag: String, throwable: Throwable, message: () -> String) {
        if (isEnabled) log('E', tag, "${message()} (${formatThrowable(throwable)})")
    }

    fun log(level: Char, tag: String, message: String) {
        if (!isEnabled) return
        enqueueFormatted(level, tag, message)
    }

    fun formatThrowable(t: Throwable): String {
        val parts = mutableListOf<String>()
        var current: Throwable? = t
        var depth = 0
        while (current != null && depth < 4) {
            val name = current.javaClass.simpleName.ifBlank { current.javaClass.name }
            val msg = current.message?.takeIf { it.isNotBlank() }
            parts += if (msg != null) "$name: $msg" else name
            current = current.cause?.takeIf { it !== current }
            depth++
        }
        return parts.joinToString(" <- ")
    }

    fun drainNativeLogs() {
        if (!isEnabled) return
        writer.execute { drainNativeLogsOnWriter() }
    }

    fun drainNativeLogsBlocking() {
        if (!isEnabled) return
        runCatching { writer.submit { drainNativeLogsOnWriter() }.get() }
    }

    private fun drainNativeLogsOnWriter() {
        val raw = runCatching { WireGuard.drainLogs()?.decodeToString() }.getOrNull() ?: return
        if (raw.isBlank()) return
        val lines = raw.lineSequence().filter { it.isNotBlank() }.toList()
        if (lines.isEmpty()) return
        lines.forEach { mirrorNativeToLogcat(it) }
        val currentStore = store ?: return
        runCatching { currentStore.appendLines(lines) }
        val bytes = runCatching { currentStore.totalBytes() }.getOrDefault(_state.value.logBytes)
        if (bytes != _state.value.logBytes) {
            updateState { copy(logBytes = bytes) }
        }
    }

    fun recordTelemetrySnapshot(context: Context, reason: String) {
        if (!isEnabled) return
        val app = context.applicationContext
        writer.execute { recordTelemetrySnapshotNow(app, reason) }
    }

    private fun recordTelemetrySnapshotNow(context: Context, reason: String) {
        if (!isEnabled) return
        val rawNativeLogs = runCatching { WireGuard.drainLogs()?.decodeToString() }.getOrNull().orEmpty()
        val sys = runCatching { SystemTelemetry.snapshot(context) }.getOrElse { "telemetry error: ${formatThrowable(it)}" }
        val native = runCatching { WireGuard.metricsSnapshot()?.decodeToString() ?: "native snapshot unavailable" }
            .getOrElse { "native snapshot unavailable: ${formatThrowable(it)}" }
        val lines = buildList {
            rawNativeLogs.lineSequence().filter { it.isNotBlank() }.forEach {
                mirrorNativeToLogcat(it)
                add(it)
            }
            add(formatLine('I', "Telemetry", "=== snapshot ($reason) ==="))
            sys.lineSequence().forEach { add(formatLine('I', "Telemetry", it)) }
            native.lineSequence().forEach { add(formatLine('I', "Telemetry", it)) }
        }
        lines.forEach { line ->
            if (line.contains(" I/Telemetry: ")) {
                mirrorToLogcat('I', "Telemetry", line.substringAfter(" I/Telemetry: "))
            }
        }
        val currentStore = store ?: return
        runCatching { currentStore.appendLines(lines) }
        val bytes = runCatching { currentStore.totalBytes() }.getOrDefault(_state.value.logBytes)
        if (bytes != _state.value.logBytes) {
            updateState { copy(logBytes = bytes) }
        }
    }

    fun refreshSize() {
        val currentStore = store ?: return
        writer.execute {
            val bytes = runCatching { currentStore.totalBytes() }.getOrDefault(0L)
            updateState { copy(logBytes = bytes) }
        }
    }

    suspend fun clear(context: Context): Boolean {
        init(context)
        if (!busyGate.tryBegin()) return false
        val app = context.applicationContext
        var bytes = _state.value.logBytes
        return try {
            withContext(Dispatchers.IO) {
                writer.submit {
                    if (isEnabled) runCatching { WireGuard.drainLogs() }
                    store?.clear()
                    File(app.cacheDir, DIR_NAME).deleteRecursively()
                    dropped.set(0)
                    bytes = runCatching { store?.totalBytes() ?: 0L }.getOrDefault(0L)
                }.get()
            }
            true
        } finally {
            busyGate.finish(logBytes = bytes, error = null)
        }
    }

    suspend fun exportReport(context: Context): File? {
        init(context)
        if (!busyGate.tryBegin()) return null
        val app = context.applicationContext
        var bytes = _state.value.logBytes
        var error: DiagnosticsError? = null
        return try {
            withContext(Dispatchers.IO) {
                writer.submit { drainNativeLogsOnWriter() }.get()

                val exportDir = File(app.cacheDir, DIR_NAME).apply { mkdirs() }
                val now = Instant.now()
                val outFile = File(exportDir, "warren-diagnostics-${exportTimestamp.format(now)}.log")

                val header = buildString {
                    appendLine("=== Warren Android Diagnostics Report ===")
                    appendLine("exported_utc=${now.truncatedTo(ChronoUnit.SECONDS)}")
                    appendLine("verbose_logging=$isEnabled")
                    appendLine()
                    appendLine("--- System & VPN Snapshot ---")
                    appendLine(runCatching { SystemTelemetry.snapshot(app, allowDiskLoad = true) }.getOrElse { "unavailable: ${formatThrowable(it)}" })
                    appendLine()
                    appendLine("--- Native WireGuard & Metrics Snapshot ---")
                    appendLine(
                        runCatching { WireGuard.metricsSnapshot()?.decodeToString() ?: "unavailable" }
                            .getOrElse { "unavailable: ${formatThrowable(it)}" },
                    )
                    appendLine()
                    appendLine("--- Recorded Logs ---")
                }

                FileOutputStream(outFile).use { out ->
                    out.write(header.toByteArray(Charsets.UTF_8))
                    store?.writeCombinedTo(out)
                }
                pruneOldExports(exportDir, keepCount = MAX_KEPT_EXPORTS, protect = outFile)
                bytes = runCatching { store?.totalBytes() ?: 0L }.getOrDefault(bytes)
                outFile
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            error = DiagnosticsError.EXPORT_FAILED
            null
        } finally {
            busyGate.finish(logBytes = bytes, error = error)
        }
    }

    internal fun pruneOldExports(exportDir: File, keepCount: Int, protect: File? = null) {
        val others = exportDir.listFiles()
            ?.filter { it.isFile && (protect == null || it != protect) }
            ?.sortedByDescending { it.lastModified() }
            ?: return
        val maxOthers = if (protect != null) (keepCount - 1).coerceAtLeast(0) else keepCount.coerceAtLeast(0)
        others.drop(maxOthers).forEach { it.delete() }
    }

    fun setError(error: DiagnosticsError?) = updateState { copy(error = error) }

    private fun enqueueFormatted(level: Char, tag: String, message: String) {
        val clean = message.trimEnd('\r', '\n').replace("\r\n", " | ").replace('\n', ' ')
        mirrorToLogcat(level, tag, clean)
        enqueueRawLines(listOf(formatLine(level, tag, clean)))
    }

    private fun enqueueRawLines(lines: List<String>) {
        val currentStore = store ?: return
        if (queued.addAndGet(lines.size) > MAX_QUEUED_LINES) {
            queued.addAndGet(-lines.size)
            dropped.addAndGet(lines.size.toLong())
            return
        }
        writer.execute {
            try {
                val droppedCount = dropped.getAndSet(0)
                val toWrite = if (droppedCount > 0) {
                    listOf(formatLine('W', "Diagnostics", "dropped $droppedCount queued log lines")) + lines
                } else lines
                runCatching { currentStore.appendLines(toWrite) }
                val bytes = runCatching { currentStore.totalBytes() }.getOrDefault(_state.value.logBytes)
                if (bytes != _state.value.logBytes) {
                    updateState { copy(logBytes = bytes) }
                }
            } finally {
                queued.addAndGet(-lines.size)
            }
        }
    }

    private fun formatLine(level: Char, tag: String, message: String): String {
        val ts = Instant.now().truncatedTo(ChronoUnit.MILLIS)
        val mono = runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)
        return "$ts [+${mono}ms] $level/$tag: $message"
    }

    private fun mirrorToLogcat(level: Char, tag: String, message: String) {
        val fullTag = "Warren.$tag"
        runCatching {
            when (level) {
                'D' -> Log.d(fullTag, message)
                'I' -> Log.i(fullTag, message)
                'W' -> Log.w(fullTag, message)
                'E' -> Log.e(fullTag, message)
                else -> Log.i(fullTag, message)
            }
        }
    }

    private fun mirrorNativeToLogcat(line: String) {
        val afterTs = line.substringAfter(' ', line)
        val level = afterTs.firstOrNull() ?: 'D'
        mirrorToLogcat(level, "Native", afterTs)
    }

    private fun updateState(change: DiagnosticsState.() -> DiagnosticsState) {
        synchronized(lock) {
            _state.value = _state.value.change()
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
