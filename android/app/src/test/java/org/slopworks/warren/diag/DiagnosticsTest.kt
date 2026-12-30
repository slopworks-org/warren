package org.slopworks.warren.diag

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.slopworks.warren.ui.formatLogSize
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException

class DiagnosticsTest {
    @get:Rule
    val temp = TemporaryFolder()

    @Test
    fun rotatingStorePreservesOrderAndRotatesAtLimit() {
        val dir = temp.newFolder("diag")
        val store = RotatingLogStore(dir, maxFileBytes = 64L)

        store.appendLine("line-1-aaaaaaaaaaaaaaaaaaaa")
        store.appendLine("line-2-bbbbbbbbbbbbbbbbbbbb")
        assertTrue(store.totalBytes() in 1..64)

        // Exceeds 64 bytes -> rotates warren.log to warren.1.log.
        store.appendLine("line-3-cccccccccccccccccccc")
        store.appendLine("line-4-dddddddddddddddddddd")

        val out = ByteArrayOutputStream()
        store.writeCombinedTo(out)
        val combined = out.toString(Charsets.UTF_8.name())
        val lines = combined.trim().lines()
        assertEquals(
            listOf(
                "line-1-aaaaaaaaaaaaaaaaaaaa",
                "line-2-bbbbbbbbbbbbbbbbbbbb",
                "line-3-cccccccccccccccccccc",
                "line-4-dddddddddddddddddddd",
            ),
            lines,
        )

        // Another rotation drops the oldest backup file so total storage stays bounded.
        store.appendLine("line-5-eeeeeeeeeeeeeeeeeeee")
        val out2 = ByteArrayOutputStream()
        store.writeCombinedTo(out2)
        val combined2 = out2.toString(Charsets.UTF_8.name())
        assertFalse(combined2.contains("line-1-"))
        assertTrue(combined2.contains("line-3-"))
        assertTrue(combined2.contains("line-5-"))
        assertTrue(store.totalBytes() <= 128L)

        store.clear()
        assertEquals(0L, store.totalBytes())
    }

    @Test
    fun formatLogSizeHandlesUnits() {
        assertEquals("0 B", formatLogSize(0))
        assertEquals("512 B", formatLogSize(512))
        assertEquals("1.5 KB", formatLogSize(1536))
        assertEquals("2.00 MB", formatLogSize(2L * 1024L * 1024L))
    }

    @Test
    fun formatThrowableChainsCausesSafely() {
        val root = IOException("connection reset")
        val outer = IllegalStateException("poll failed", root)
        assertEquals(
            "IllegalStateException: poll failed <- IOException: connection reset",
            DiagnosticsLog.formatThrowable(outer),
        )
    }

    @Test
    fun busyGateRejectsDuplicatesAndResetsOnCancellationOrFailure() {
        val flow = MutableStateFlow(DiagnosticsState(error = DiagnosticsError.EXPORT_FAILED))
        val gate = DiagnosticsBusyGate(flow)

        assertTrue(gate.tryBegin())
        assertTrue(flow.value.busy)
        assertNull(flow.value.error)

        // Duplicate call while busy is rejected without overwriting state.
        flow.value = flow.value.copy(error = DiagnosticsError.NO_SHARE_APP)
        assertFalse(gate.tryBegin())
        assertTrue(flow.value.busy)
        assertEquals(DiagnosticsError.NO_SHARE_APP, flow.value.error)

        // Guaranteed reset on failure.
        var caughtFailure: RuntimeException? = null
        try {
            throw RuntimeException("boom")
        } catch (e: RuntimeException) {
            caughtFailure = e
        } finally {
            gate.finish(logBytes = 123L, error = if (caughtFailure != null) DiagnosticsError.EXPORT_FAILED else null)
        }
        assertFalse(flow.value.busy)
        assertEquals(123L, flow.value.logBytes)
        assertEquals(DiagnosticsError.EXPORT_FAILED, flow.value.error)

        // Guaranteed reset on CancellationException.
        assertTrue(gate.tryBegin())
        var cancelled = false
        try {
            throw CancellationException("cancelled")
        } catch (_: CancellationException) {
            cancelled = true
        } finally {
            gate.finish(logBytes = 456L, error = null)
        }
        assertTrue(cancelled)
        assertFalse(flow.value.busy)
        assertEquals(456L, flow.value.logBytes)
        assertNull(flow.value.error)
    }

    @Test
    fun pruneOldExportsKeepsNewestThreeIncludingProtectedFile() {
        val dir = temp.newFolder("exports")
        val files = (1..5).map { idx ->
            File(dir, "export-$idx.log").apply {
                writeText("report $idx")
                setLastModified(idx * 1000L)
            }
        }
        val protectedNew = files.last()
        DiagnosticsLog.pruneOldExports(dir, keepCount = 3, protect = protectedNew)
        val remaining = dir.listFiles()?.map { it.name }?.sorted()
        assertEquals(listOf("export-3.log", "export-4.log", "export-5.log"), remaining)
    }
}
