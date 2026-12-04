package com.aerobox.data.repository

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import com.aerobox.appContainer
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

interface SelectedNodeStore {
    suspend fun read(): Long
    suspend fun write(id: Long)
    suspend fun replace(expected: Long, replacement: Long)
}

class PreferenceSelectedNodeStore internal constructor(private val preferences: DataStore<Preferences>) : SelectedNodeStore {
    constructor(context: Context) : this(context.appContainer.settingsStore)

    override suspend fun read() = preferences.data.first()[KEY] ?: -1L
    override suspend fun write(id: Long) { preferences.edit { it[KEY] = id } }
    override suspend fun replace(expected: Long, replacement: Long) {
        preferences.edit {
            if ((it[KEY] ?: -1L) == expected) it[KEY] = replacement
        }
    }

    internal companion object {
        val KEY = longPreferencesKey("last_selected_node_id")
    }
}

internal data class NodeSelectionCommit<T>(val result: T, val replacement: Long? = null)

/** Call under the node mutation locks, with database I/O confined to [commit]. */
internal suspend fun <T> SelectedNodeStore.repairAfterMutation(
    commit: suspend (selectedId: Long) -> NodeSelectionCommit<T>
): T {
    val selectedId = read()
    // Once a database mutation commits, screen cancellation must not skip its selection repair.
    return withContext(NonCancellable) {
        val committed = commit(selectedId)
        committed.replacement?.takeIf { it != selectedId }?.let { replace(selectedId, it) }
        committed.result
    }
}
