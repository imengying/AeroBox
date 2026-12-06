package com.aerobox.viewmodel

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class UiOperationStateTest {
    @Test fun finishingOrCancellingOneOperationKeepsOtherWorkBusy() = runTest {
        val state = UiOperationState()
        val firstResult = CompletableDeferred<Int>()
        val lastResult = CompletableDeferred<Int>()
        val first = async { state.run { firstResult.await() } }
        val cancelled = async { state.run { CompletableDeferred<Unit>().await() } }
        val last = async { state.run { lastResult.await() } }
        runCurrent()
        assertTrue(state.busy.value)
        firstResult.complete(1)
        assertEquals(1, first.await().getOrThrow())
        assertTrue(state.busy.value)
        cancelled.cancelAndJoin()
        assertTrue(state.busy.value)
        lastResult.complete(3)
        assertEquals(3, last.await().getOrThrow())
        assertFalse(state.busy.value)
    }

    @Test fun cancellationNeverPublishesAFailureAndRetryIsAvailable() = runTest {
        val state = UiOperationState()
        var reported = false
        val worker = async {
            state.run { CompletableDeferred<Unit>().await() }.onFailure { reported = true }
        }
        runCurrent()
        worker.cancelAndJoin()
        assertFalse(reported)
        assertFalse(state.busy.value)
        val failure = IllegalStateException("read failed")
        assertSame(failure, state.run { throw failure }.exceptionOrNull())
        assertFalse(state.busy.value)
        assertEquals("retry", state.run { "retry" }.getOrThrow())
    }

    @Test fun cancelledBlockingWorkCannotTurnItsCompletionIntoAResult() = runTest {
        for (fail in listOf(false, true)) {
            val state = UiOperationState()
            var published = false
            val worker = async {
                state.run {
                    currentCoroutineContext().cancel(CancellationException("screen closed"))
                    if (fail) throw IllegalStateException("late IO failure")
                    "late result"
                }.also { published = true }
            }
            worker.join()
            assertTrue(worker.isCancelled)
            assertFalse(published)
            assertFalse(state.busy.value)
        }
    }
}
