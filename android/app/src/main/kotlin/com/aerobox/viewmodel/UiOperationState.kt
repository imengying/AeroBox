package com.aerobox.viewmodel

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Tracks overlapping operations without turning coroutine cancellation into a UI error. */
internal class UiOperationState {
    private val lock = Any()
    private var running = 0
    private val _busy = MutableStateFlow(false)
    val busy = _busy.asStateFlow()

    suspend fun <T> run(action: suspend () -> T): Result<T> {
        currentCoroutineContext().ensureActive()
        synchronized(lock) {
            running++
            _busy.value = true
        }
        return try {
            val result = action()
            currentCoroutineContext().ensureActive()
            Result.success(result)
        } catch (error: CancellationException) {
            throw error
        } catch (error: Exception) {
            currentCoroutineContext().ensureActive()
            Result.failure(error)
        } finally {
            synchronized(lock) {
                running--
                _busy.value = running > 0
            }
        }
    }
}
