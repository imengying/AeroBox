package com.aerobox.data.repository

import com.aerobox.core.logging.RuntimeLogBuffer
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import kotlinx.coroutines.CancellationException

internal fun normalizeUpdateInterval(interval: Long): Long =
    interval.coerceAtLeast(SubscriptionRepository.MIN_UPDATE_INTERVAL_MS)

internal fun Subscription.nextAutoUpdateAt(): Long? {
    if (!autoUpdate || isLocalGroup()) return null
    if (updateTime <= 0L) return 0L
    val interval = normalizeUpdateInterval(updateInterval)
    return if (interval > Long.MAX_VALUE - updateTime) Long.MAX_VALUE else updateTime + interval
}

internal data class SubscriptionSchedule(val intervalMs: Long, val nextRunAtMs: Long)

internal fun subscriptionSchedule(subscriptions: List<Subscription>, now: Long): SubscriptionSchedule? {
    var period = Long.MAX_VALUE
    var nextDue: Long? = null
    for (subscription in subscriptions) {
        val dueAt = subscription.nextAutoUpdateAt() ?: continue
        period = minOf(period, normalizeUpdateInterval(subscription.updateInterval))
        nextDue = minOf(nextDue ?: dueAt, dueAt)
    }
    return SubscriptionSchedule(period, (nextDue ?: return null).coerceAtLeast(now))
}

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
