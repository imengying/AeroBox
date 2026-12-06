package com.aerobox.core.`native`

import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class NativeProbeCallTest {
    @Test fun cancellationReleasesTheNativeCallAndPlatformBeforeReturningWithoutCancellingOtherProbes() = runBlocking {
        val next = AtomicInteger()
        val cancelled = ConcurrentHashMap.newKeySet<Long>()
        val gates = (1L..2L).associateWith { CountDownLatch(1) }
        val entered = (1L..2L).associateWith { CompletableDeferred<Unit>() }
        val closed = ConcurrentHashMap.newKeySet<Long>()
        suspend fun probe() = nativeProbeCall(
            begin = { next.incrementAndGet().toLong() },
            cancel = { id -> cancelled.add(id); gates.getValue(id).countDown() }
        ) { id ->
            entered.getValue(id).complete(Unit)
            try {
                check(gates.getValue(id).await(5, TimeUnit.SECONDS)) { "Native call was not cancelled" }
                42
            } finally {
                closed.add(id)
            }
        }
        val first = async { probe() }
        withTimeout(2_000) { entered.getValue(1).await() }
        val second = async { probe() }
        withTimeout(2_000) { entered.getValue(2).await() }
        withTimeout(2_000) { first.cancelAndJoin() }
        assertTrue(first.isCancelled)
        assertTrue(closed.contains(1))
        assertFalse(closed.contains(2))
        assertFalse(cancelled.contains(2))
        assertTrue(second.isActive)
        gates.getValue(2).countDown()
        assertEquals(42, withTimeout(2_000) { second.await() })
        assertEquals(setOf(1L, 2L), closed)
        assertEquals(setOf(1L, 2L), cancelled)
    }

    @Test fun cancellationBeforeEnteringJniRetiresTheRequestWithoutStartingWork() = runBlocking {
        var queried = false
        val retired = ConcurrentHashMap.newKeySet<Long>()
        val task = launch {
            val job = currentCoroutineContext().job
            nativeProbeCall(
                begin = { job.cancel(); 7L },
                cancel = { retired.add(it) },
                query = { queried = true }
            )
        }
        task.join()
        assertTrue(task.isCancelled)
        assertFalse(queried)
        assertEquals(setOf(7L), retired)
    }

    @Test fun cleanupDoesNotReplaceTheOriginalNativeFailure() = runBlocking {
        val original = IOException("TLS handshake failed")
        val cleanup = IOException("Failed to retire request")
        var retired = false
        try {
            nativeProbeCall<Int>(
                begin = { 1L },
                cancel = { retired = true; throw cleanup },
                query = { throw original }
            )
        } catch (error: IOException) {
            assertTrue(retired)
            assertEquals(original.message, error.message)
            // Coroutine stack recovery can copy the exception across IO dispatch.
            assertTrue(generateSequence<Throwable>(error) { it.cause }.any { it === original })
            return@runBlocking
        }
        fail("Native failure was lost")
    }
}
