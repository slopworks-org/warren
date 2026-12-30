package org.slopworks.warren.diag

import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream

internal const val DEFAULT_MAX_LOG_FILE_BYTES = 4L * 1024L * 1024L

internal class RotatingLogStore(
    private val dir: File,
    private val maxFileBytes: Long = DEFAULT_MAX_LOG_FILE_BYTES,
) {
    private val lock = Any()
    private val activeFile = File(dir, "warren.log")
    private val backupFile = File(dir, "warren.1.log")

    fun appendLine(line: String) = appendLines(listOf(line))

    fun appendLines(lines: List<String>) {
        if (lines.isEmpty()) return
        val payload = buildString {
            lines.forEach { line ->
                append(line)
                append('\n')
            }
        }.toByteArray(Charsets.UTF_8)
        synchronized(lock) {
            dir.mkdirs()
            val currentSize = if (activeFile.isFile) activeFile.length() else 0L
            if (currentSize > 0L && currentSize + payload.size > maxFileBytes) {
                rotateLocked()
            }
            FileOutputStream(activeFile, true).use { it.write(payload) }
        }
    }

    fun totalBytes(): Long = synchronized(lock) {
        (if (backupFile.isFile) backupFile.length() else 0L) +
            (if (activeFile.isFile) activeFile.length() else 0L)
    }

    fun writeCombinedTo(out: OutputStream) = synchronized(lock) {
        if (backupFile.isFile) backupFile.inputStream().use { it.copyTo(out) }
        if (activeFile.isFile) activeFile.inputStream().use { it.copyTo(out) }
    }

    fun clear() = synchronized(lock) {
        if (activeFile.exists()) activeFile.delete()
        if (backupFile.exists()) backupFile.delete()
    }

    private fun rotateLocked() {
        if (backupFile.exists()) backupFile.delete()
        if (activeFile.exists() && !activeFile.renameTo(backupFile)) {
            activeFile.inputStream().use { input ->
                FileOutputStream(backupFile).use { output -> input.copyTo(output) }
            }
            activeFile.delete()
        }
    }
}
