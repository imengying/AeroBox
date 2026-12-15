package com.aerobox.work

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.await
import com.aerobox.appContainer
import com.aerobox.data.repository.subscriptionSchedule
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.TimeUnit

object SubscriptionUpdateScheduler {
    private const val WORK_NAME = "aerobox_subscription_auto_update"

    private val scheduleLock = Mutex()

    suspend fun reconfigure(context: Context) = scheduleLock.withLock {
        val appContext = context.applicationContext
        val workManager = WorkManager.getInstance(appContext)
        val repository = appContext.appContainer.subscriptionRepository
        val schedule = subscriptionSchedule(repository.getAllSubscriptions().first(), System.currentTimeMillis())
        if (schedule == null) {
            workManager.cancelUniqueWork(WORK_NAME).await()
            return@withLock
        }

        val request = PeriodicWorkRequestBuilder<SubscriptionUpdateWorker>(
            schedule.intervalMs,
            TimeUnit.MILLISECONDS
        )
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            // UPDATE keeps the period count. Initial delay only applies before the first run.
            .setNextScheduleTimeOverride(schedule.nextRunAtMs)
            .build()

        workManager.enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        ).await()
        Unit
    }
}
