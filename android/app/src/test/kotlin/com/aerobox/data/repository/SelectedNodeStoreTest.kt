package com.aerobox.data.repository

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SelectedNodeStoreTest {
    @get:Rule val temporary = TemporaryFolder()

    @Test fun deletionRepairPreservesChoicesMadeDuringTheDatabaseCommit() = runTest {
        val store = PreferenceSelectedNodeStore(PreferenceDataStoreFactory.create(scope = backgroundScope) {
            temporary.root.resolve("delete.preferences_pb")
        })
        for (newChoice in listOf(null, 77L, 0L)) {
            store.write(10L)
            val deleting = CompletableDeferred<Unit>()
            val finishCommit = CompletableDeferred<Unit>()
            val mutation = async {
                store.repairAfterMutation { selected ->
                    assertEquals(10L, selected)
                    deleting.complete(Unit)
                    finishCommit.await()
                    NodeSelectionCommit("deleted", 20L)
                }
            }
            deleting.await()
            newChoice?.let { store.write(it) }
            finishCommit.complete(Unit)
            assertEquals("deleted", mutation.await())
            assertEquals(newChoice ?: 20L, store.read())
        }
    }

    @Test fun refreshUsesPersistedMatchesOrFallbackAndPreservesNewUserChoices() = runTest {
        val store = PreferenceSelectedNodeStore(PreferenceDataStoreFactory.create(scope = backgroundScope) {
            temporary.root.resolve("refresh.preferences_pb")
        })
        val original = ProxyNode(id = 10, name = "selected", type = ProxyType.SHADOWSOCKS,
            server = "old.example", port = 443, subscriptionId = 1)
        val unrelated = original.copy(id = 20, name = "different", server = "new.example")
        val matched = original.copy(id = 21)
        val cases = listOf(
            Triple(10L, listOf(unrelated, original), 10L),
            Triple(10L, listOf(unrelated, matched), 21L),
            Triple(10L, listOf(unrelated), 20L),
            Triple(10L, emptyList(), 0L),
            Triple(99L, listOf(unrelated), 99L)
        )
        for ((selected, persisted, expected) in cases) {
            for (newChoice in listOf(null, 77L)) {
                store.write(selected)
                val refreshing = CompletableDeferred<Unit>()
                val finishCommit = CompletableDeferred<Unit>()
                val mutation = async {
                    store.repairAfterMutation { snapshot ->
                        refreshing.complete(Unit)
                        finishCommit.await()
                        NodeSelectionCommit(Unit,
                            SubscriptionUpdatePlanner.selectionAfterRefresh(snapshot, listOf(original), persisted))
                    }
                }
                refreshing.await()
                newChoice?.let { store.write(it) }
                finishCommit.complete(Unit)
                mutation.await()
                assertEquals(newChoice ?: expected, store.read())
            }
        }
    }

    @Test fun cancellationCannotSkipRepairAfterCommitAndFailedCommitDoesNotWrite() = runTest {
        val store = PreferenceSelectedNodeStore(PreferenceDataStoreFactory.create(scope = backgroundScope) {
            temporary.root.resolve("cancel.preferences_pb")
        })
        store.write(10L)
        val committed = CompletableDeferred<Unit>()
        val finishCommit = CompletableDeferred<Unit>()
        val mutation = async {
            store.repairAfterMutation {
                committed.complete(Unit)
                finishCommit.await()
                NodeSelectionCommit(Unit, 20L)
            }
        }
        committed.await()
        mutation.cancel()
        finishCommit.complete(Unit)
        mutation.join()
        assertEquals(20L, store.read())
        try {
            store.repairAfterMutation<Unit> { throw IOException("transaction rolled back") }
            fail("Expected database failure")
        } catch (_: IOException) {
            assertEquals(20L, store.read())
        }
    }
}
