package org.slopworks.warren.vpn

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import org.slopworks.warren.diag.DiagnosticsLog

internal suspend fun retryTunnel(
    desired: () -> Boolean,
    attempt: suspend () -> Unit,
    canRetry: () -> Boolean,
    wait: suspend (Long) -> Unit,
    hasAlternative: () -> Boolean = { false },
    shouldResetBackoff: () -> Boolean = { false },
) {
    var backoff = 1000L
    while (currentCoroutineContext().isActive && desired()) {
        val failed = try {
            attempt()
            backoff = 1000L
            false
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (!canRetry()) return
            val reset = shouldResetBackoff()
            if (reset) backoff = 1000L
            DiagnosticsLog.w("Retry", e) { "tunnel attempt failed; backoff=${backoff}ms reset=$reset" }
            true
        }
        if (!desired()) return
        if (failed && hasAlternative()) {
            DiagnosticsLog.i("Retry") { "failing over immediately to alternative hub endpoint" }
            continue
        }
        wait(backoff)
        if (failed) backoff = (backoff * 2).coerceAtMost(30_000)
    }
}
