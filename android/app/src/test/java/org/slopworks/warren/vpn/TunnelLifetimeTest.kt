package org.slopworks.warren.vpn

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class TunnelLifetimeTest {
    private fun CoroutineScope.startWorker(
        lifetime: TunnelLifetime,
        record: Replacement,
        entered: CompletableDeferred<Unit>,
        finishClose: CompletableDeferred<Unit>,
        onClosing: () -> Unit = {},
    ) = launch {
        lifetime.run {
            entered.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                withContext(NonCancellable) {
                    onClosing()
                    finishClose.await()
                    record.forwarding = false
                }
            }
        }
    }

    @Test
    fun failedStopSignalStillClosesOldWorkerAndKeepsReceiptForRetry() = runBlocking {
        withTimeout(5000) {
            val record = Replacement()
            val lifetime = TunnelLifetime()
            val (entered, closing, finishClose) = Triple(CompletableDeferred<Unit>(), CompletableDeferred<Unit>(), CompletableDeferred<Unit>())
            val worker = startWorker(lifetime, record, entered, finishClose) { closing.complete(Unit) }
            entered.await()
            val fault = IOException("stop dispatch failed")
            val first = async { runCatching { lifetime.replace(record::pause, { throw fault }, record::commit) } }
            try {
                closing.await()
                assertTrue(record.forwarding)
                assertFalse(first.isCompleted)
                record.assertPendingOld()
            } finally {
                finishClose.complete(Unit)
            }
            assertSame(fault, first.await().exceptionOrNull())
            worker.join()
            assertFalse(record.forwarding)
            record.assertPendingOld()

            lifetime.replace(record::pause, {}, record::commit)
            record.assertCommittedNew()
        }
    }

    @Test
    fun interruptedReplacementAndFailedCommitRetainStoppedOldIdentityAndReceipt() = runBlocking {
        withTimeout(5000) {
            val record = Replacement()
            val oldProcess = TunnelLifetime()
            val (entered, stopping, finishClose) = Triple(CompletableDeferred<Unit>(), CompletableDeferred<Unit>(), CompletableDeferred<Unit>())
            val worker = startWorker(oldProcess, record, entered, finishClose)
            entered.await()
            val replacement = launch { oldProcess.replace(record::pause, { stopping.complete(Unit) }, record::commit) }
            try {
                stopping.await()
                replacement.cancelAndJoin()
                record.assertPendingOld()
            } finally {
                finishClose.complete(Unit)
            }
            worker.join()

            val restarted = TunnelLifetime()
            val diskFault = IOException("atomic install failed")
            assertSame(diskFault, runCatching { restarted.replace(record::pause, {}, { throw diskFault }) }.exceptionOrNull())
            assertFalse(record.forwarding)
            record.assertPendingOld()
            restarted.replace(record::pause, {}, record::commit)
            record.assertCommittedNew()
        }
    }

    private class Replacement {
        var current = "old"; private set
        var desired = true; private set
        var pending = true; private set
        var forwarding = true

        fun pause() { assertTrue(pending); desired = false }
        fun commit() { assertFalse(forwarding); assertTrue(pending); current = "new"; pending = false }
        fun assertPendingOld() { assertEquals("old", current); assertFalse(desired); assertTrue(pending) }
        fun assertCommittedNew() { assertEquals("new", current); assertFalse(pending); assertFalse(desired) }
    }
}
