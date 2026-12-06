package com.aerobox.core.`native`

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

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
        // cancellation from another thread can interrupt native DNS/handshakes.
        suspendCancellableCoroutine { continuation ->
            continuation.invokeOnCancellation { cause ->
                try { cancel(request) }
                catch (error: Throwable) { cause?.addSuppressed(error) }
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
