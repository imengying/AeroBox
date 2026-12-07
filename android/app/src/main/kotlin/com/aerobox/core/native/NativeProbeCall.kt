package com.aerobox.core.`native`

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

private val probeCancellationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

/** Keep the platform lease until JNI returns, while cancellation signals only this request. */
internal suspend fun <T> nativeProbeCall(
    begin: () -> Long,
    cancel: (Long) -> Unit,
    query: (Long) -> T
): T = withContext(Dispatchers.IO) {
    val request = begin()
    var failure: Throwable? = null
    try {
        // This blocking body runs on IO. Register before entering JNI so a
        // cancellation from another thread (including Main) dispatches JNI cancel off-thread.
        suspendCancellableCoroutine { continuation ->
            continuation.invokeOnCancellation {
                probeCancellationScope.launch {
                    try {
                        cancel(request)
                    } catch (_: Throwable) {
                    }
                }
            }
            if (continuation.isActive) {
                continuation.resumeWith(runCatching { query(request) })
            }
        }
    } catch (error: Throwable) {
        failure = error
        throw error
    } finally {
        // Also retires a request cancelled before its JNI call could begin.
        try { cancel(request) }
        catch (error: Throwable) {
            val original = failure
            if (original == null) throw error else original.addSuppressed(error)
        }
    }
}
