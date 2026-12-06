package com.aerobox.data.repository

import com.aerobox.core.logging.RuntimeLogBuffer
import kotlinx.coroutines.CancellationException

/** A scheduling failure cannot undo committed imports/restores; startup retries scheduling. */
internal suspend fun rescheduleCommittedUpdates(reschedule: suspend () -> Unit) {
    try {
        reschedule()
    } catch (error: CancellationException) {
        throw error
    } catch (error: Exception) {
        RuntimeLogBuffer.appendError("Unable to update subscription auto-refresh schedule: ${error.message ?: error.javaClass.simpleName}")
    }
}
