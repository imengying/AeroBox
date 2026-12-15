package com.aerobox.data.repository

import com.aerobox.data.model.NodeLatencyState
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyNodeMatcher

internal data class SubscriptionUpdatePlan(
    val nodes: List<ProxyNode>,
    val added: List<ProxyNode>,
    val changed: List<ProxyNode>,
    val removed: List<ProxyNode>,
    val summary: SubscriptionUpdateSummary
) {
    suspend fun replacementFor(selectedId: Long, readPersisted: suspend () -> List<ProxyNode>): Long? {
        if (removed.none { it.id == selectedId }) return null
        // Only new nodes lack a database ID in the plan.
        val persisted = if (added.isEmpty()) nodes else readPersisted()
        return SubscriptionUpdatePlanner.selectionAfterRefresh(selectedId, removed, persisted)
    }
}

/** Pure calculation against the current transaction snapshot; performs no I/O. */
internal object SubscriptionUpdatePlanner {
    fun selectionAfterRefresh(selectedId: Long, existing: List<ProxyNode>, refreshed: List<ProxyNode>): Long? {
        val selected = existing.firstOrNull { it.id == selectedId } ?: return null
        return refreshed.firstOrNull { it.id == selectedId }?.id
            ?: ProxyNodeMatcher(refreshed).takeBestMatch(selected)?.node?.id
            ?: refreshed.firstOrNull()?.id
            ?: 0L
    }

    fun plan(existing: List<ProxyNode>, fresh: List<ProxyNode>, subscriptionId: Long, now: Long): SubscriptionUpdatePlan {
        // An unchanged subscription needs neither matching indexes nor database writes for its nodes.
        if (unchanged(existing, fresh, subscriptionId)) {
            return SubscriptionUpdatePlan(existing, emptyList(), emptyList(), emptyList(), SubscriptionUpdateSummary())
        }
        val matcher = ProxyNodeMatcher(existing)
        val added = mutableListOf<ProxyNode>()
        val changed = mutableListOf<ProxyNode>()
        val retained = HashSet<Long>(existing.size)
        var updatedCount = 0
        var previousOrder = (existing.firstOrNull()?.createdAt ?: now) - 1L
        val nodes = fresh.mapIndexed { index, freshNode ->
            val match = matcher.takeBestMatch(freshNode)
            val order = maxOf(existing.getOrNull(index)?.createdAt ?: Long.MIN_VALUE, previousOrder + 1L)
            previousOrder = order
            val node = freshNode.copy(
                id = match?.node?.id ?: 0L,
                subscriptionId = subscriptionId,
                latency = if (match?.sameConnection == true) match.node.latency else NodeLatencyState.UNTESTED,
                createdAt = order
            )
            if (match == null) {
                added += node
            } else {
                retained += match.node.id
                if (node != match.node) {
                    changed += node
                    // Persist a reorder without counting it as a connection change.
                    if (!match.sameConnection || node.name != match.node.name) updatedCount++
                }
            }
            node
        }
        val removed = existing.filterNot { it.id in retained }
        return SubscriptionUpdatePlan(
            nodes, added, changed, removed,
            SubscriptionUpdateSummary(addedCount = added.size, updatedCount = updatedCount, deletedCount = removed.size)
        )
    }

    private fun unchanged(existing: List<ProxyNode>, fresh: List<ProxyNode>, subscriptionId: Long): Boolean {
        if (existing.size != fresh.size) return false
        for (index in existing.indices) {
            val old = existing[index]
            if (index > 0 && old.createdAt <= existing[index - 1].createdAt) return false
            val incoming = fresh[index].copy(
                id = old.id, subscriptionId = subscriptionId, latency = old.latency, createdAt = old.createdAt
            )
            if (old != incoming) return false
        }
        return true
    }
}
