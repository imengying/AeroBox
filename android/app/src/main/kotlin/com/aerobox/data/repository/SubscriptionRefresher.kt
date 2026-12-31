package com.aerobox.data.repository

import android.content.Context
import androidx.room.withTransaction
import com.aerobox.R
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal class SubscriptionRefresher(
    private val appContext: Context,
    private val database: com.aerobox.data.database.AppDatabase,
    private val importer: SubscriptionImporter,
    private val selectedNodeStore: SelectedNodeStore,
    private val subscriptionMutationLock: (Long) -> Mutex
) {
    private val subscriptionDao = database.subscriptionDao()
    private val proxyNodeDao = database.proxyNodeDao()
    private val subscriptionRefreshLocks = Array(SUBSCRIPTION_LOCK_COUNT) { Mutex() }

    private sealed interface RefreshCommitOutcome {
        data class Retry(val subscription: Subscription) : RefreshCommitOutcome

        data class Success(
            val subscription: Subscription,
            val replacementId: Long?,
            val summary: SubscriptionUpdateSummary
        ) : RefreshCommitOutcome

        data object Deleted : RefreshCommitOutcome
    }

    suspend fun refresh(subscription: Subscription): SubscriptionUpdateResult {
        return subscriptionRefreshLock(subscription.id).withLock {
            var snapshot = subscriptionMutationLock(subscription.id).withLock {
                subscriptionDao.getById(subscription.id)
            } ?: throw IllegalStateException("Subscription no longer exists")

            repeat(MAX_REFRESH_SNAPSHOT_RETRIES) {
                if (snapshot.isLocalGroup()) {
                    throw IllegalStateException(appContext.getString(R.string.error_local_group_no_remote_refresh))
                }

                val prepared = importer.prepareRemote(snapshot.url)
                val outcome = subscriptionMutationLock(snapshot.id).withLock {
                    selectedNodeStore.repairAfterMutation { selectedNodeId ->
                        val committed = database.withTransaction {
                            val current = subscriptionDao.getById(snapshot.id)
                                ?: return@withTransaction RefreshCommitOutcome.Deleted
                            if (current.url != snapshot.url) {
                                return@withTransaction RefreshCommitOutcome.Retry(current)
                            }

                            val existingNodes = proxyNodeDao.getNodesBySubscription(current.id)
                            val plan = SubscriptionUpdatePlanner.plan(existingNodes, prepared.nodes, current.id, System.currentTimeMillis())
                            if (plan.removed.isNotEmpty()) proxyNodeDao.deleteAll(plan.removed)
                            if (plan.changed.isNotEmpty()) proxyNodeDao.updateAll(plan.changed)
                            if (plan.added.isNotEmpty()) proxyNodeDao.insertAll(plan.added)
                            val updatedRows = subscriptionDao.updateRefreshState(
                                id = current.id,
                                url = prepared.resolvedUrl ?: current.url,
                                updateTime = System.currentTimeMillis(),
                                nodeCount = plan.nodes.size,
                                trafficBytes = prepared.trafficBytes,
                                expireTimestamp = prepared.expireTimestamp,
                                updateInterval = prepared.resolvedUpdateInterval
                                    ?.takeIf { current.autoUpdate }
                                    ?: normalizeUpdateInterval(current.updateInterval)
                            )
                            if (updatedRows != 1) {
                                throw IllegalStateException("Subscription disappeared during refresh commit")
                            }
                            RefreshCommitOutcome.Success(
                                subscription = current,
                                replacementId = plan.replacementFor(selectedNodeId) {
                                    proxyNodeDao.getNodesBySubscription(current.id)
                                },
                                summary = plan.summary
                            )
                        }
                        NodeSelectionCommit(committed, (committed as? RefreshCommitOutcome.Success)?.replacementId)
                    }
                }

                when (outcome) {
                    RefreshCommitOutcome.Deleted -> {
                        throw IllegalStateException("Subscription was deleted during refresh")
                    }

                    is RefreshCommitOutcome.Retry -> {
                        snapshot = outcome.subscription
                    }

                    is RefreshCommitOutcome.Success -> {
                        return@withLock SubscriptionUpdateResult(
                            subscriptionId = outcome.subscription.id,
                            summary = outcome.summary,
                            metadataFromHeader = prepared.metadataFromHeader
                        )
                    }
                }
            }

            throw IllegalStateException("Subscription changed repeatedly during refresh")
        }
    }

    private fun subscriptionRefreshLock(subscriptionId: Long): Mutex {
        return subscriptionRefreshLocks[(subscriptionId and (SUBSCRIPTION_LOCK_COUNT - 1).toLong()).toInt()]
    }

    private companion object {
        const val MAX_REFRESH_SNAPSHOT_RETRIES = 3
    }
}
