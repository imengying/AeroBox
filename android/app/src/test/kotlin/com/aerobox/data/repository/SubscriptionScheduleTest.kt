package com.aerobox.data.repository

import com.aerobox.data.model.Subscription
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SubscriptionScheduleTest {
    private val hour = 3_600_000L
    private val day = 24 * hour
    private val first = Subscription(
        name = "A", url = "https://a.example", updateTime = day, autoUpdate = true, updateInterval = day
    )

    @Test fun staggeredDailyUpdatesKeepTheirOwnDeadlinesAcrossPeriods() {
        val second = first.copy(name = "B", url = "https://b.example", updateTime = day + hour)
        val refreshed = first.copy(updateTime = 2 * day)
        assertEquals(SubscriptionSchedule(day, 2 * day), subscriptionSchedule(listOf(first, second), day + hour))
        assertEquals(SubscriptionSchedule(day, 2 * day + hour), subscriptionSchedule(listOf(refreshed, second), 2 * day))
        assertEquals(SubscriptionSchedule(day, 3 * day),
            subscriptionSchedule(listOf(refreshed, second.copy(updateTime = 2 * day + hour)), 2 * day + hour))
    }

    @Test fun localAndManualSubscriptionsNeverScheduleWork() {
        val ignored = listOf(first.copy(url = " "), first.copy(autoUpdate = false))
        assertNull(subscriptionSchedule(ignored, day))
        assertNull(subscriptionSchedule(emptyList(), day))
        assertEquals(SubscriptionSchedule(day, 2 * day), subscriptionSchedule(ignored + first, day))
    }

    @Test fun neverUpdatedAndOverdueSubscriptionsAreDueNow() {
        for (time in listOf(0L, day)) {
            assertEquals(SubscriptionSchedule(day, 3 * day),
                subscriptionSchedule(listOf(first.copy(updateTime = time)), 3 * day))
        }
    }

    @Test fun shortestPeriodAndEarliestDeadlineCanComeFromDifferentSubscriptions() {
        val minimum = SubscriptionRepository.MIN_UPDATE_INTERVAL_MS
        val recent = first.copy(updateTime = 2 * day - 1, updateInterval = 1L)
        assertEquals(2 * day - 1 + minimum, recent.nextAutoUpdateAt())
        assertEquals(SubscriptionSchedule(minimum, 2 * day), subscriptionSchedule(listOf(first, recent), 2 * day - 1))
        assertEquals(Long.MAX_VALUE, first.copy(updateInterval = Long.MAX_VALUE).nextAutoUpdateAt())
    }
}
