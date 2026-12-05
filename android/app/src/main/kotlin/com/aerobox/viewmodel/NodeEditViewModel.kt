package com.aerobox.viewmodel

import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.runtime.snapshotFlow
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.aerobox.R
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.repository.NodeUpdateResult
import com.aerobox.viewmodel.nodeeditor.NodeDraftStore
import com.aerobox.viewmodel.nodeeditor.NodeEditDraft
import com.aerobox.viewmodel.nodeeditor.NodeEditFields
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class NodeEditState(
    val draft: NodeEditDraft? = null,
    val loading: Boolean = true,
    val saving: Boolean = false,
    val remote: Boolean = false,
    val conflict: Boolean = false,
    val missing: Boolean = false,
    val completed: Boolean = false,
    val message: Int? = null,
    val details: String? = null
)

/** Owns loading, durable drafts and save lifetime independently of the Compose screen. */
class NodeEditViewModel(
    private val nodeId: Long,
    private val load: suspend (Long) -> ProxyNode?,
    private val isRemote: suspend (Long) -> Boolean,
    private val update: suspend (ProxyNode, ProxyNode) -> NodeUpdateResult,
    private val drafts: NodeDraftStore,
    private val errorMessage: (Exception) -> String
) : ViewModel() {
    private val mutable = MutableStateFlow(NodeEditState())
    val state = mutable.asStateFlow()
    private var writer: Job? = null
    private var loader: Job? = null
    private class TextInput(val state: TextFieldState, var appliedText: String)
    private val textInputs = linkedMapOf<String, TextInput>()

    init { reload(discard = false) }

    /** Survives lazy-row disposal; the durable draft remains the saved representation. */
    fun textInput(key: String): TextFieldState {
        textInputs[key]?.let { return it.state }
        val text = requireNotNull(mutable.value.draft).value(NodeEditFields.byKey.getValue(key))
        val input = TextInput(TextFieldState(text), text)
        textInputs[key] = input
        viewModelScope.launch {
            snapshotFlow { input.state.text.toString() }.collect { flushTextInputs() }
        }
        return input.state
    }

    fun hasChanges(): Boolean {
        flushTextInputs()
        return mutable.value.draft?.changed == true
    }

    fun change(key: String, value: String) {
        val current = mutable.value
        if (current.saving || current.loading || current.completed || current.missing) return
        val draft = pendingTextDraft(current)?.change(key, value) ?: return
        applyDraft(current, draft)
    }

    private fun flushTextInputs() {
        val current = mutable.value
        if (current.saving || current.loading || current.completed || current.missing) return
        pendingTextDraft(current)?.let { applyDraft(current, it) }
    }

    private fun pendingTextDraft(current: NodeEditState): NodeEditDraft? {
        var draft = current.draft ?: return null
        for ((key, input) in textInputs) {
            val text = input.state.text.toString()
            if (text != input.appliedText) draft = draft.change(key, text)
        }
        return draft
    }

    private fun syncTextInputs(draft: NodeEditDraft) {
        for ((key, input) in textInputs) {
            val text = draft.value(NodeEditFields.byKey.getValue(key))
            input.appliedText = text
            if (input.state.text.toString() != text) input.state.setTextAndPlaceCursorAtEnd(text)
        }
    }

    private fun applyDraft(current: NodeEditState, draft: NodeEditDraft) {
        syncTextInputs(draft)
        if (draft == current.draft) return
        mutable.value = current.copy(draft = draft)
        val previous = writer
        previous?.cancel()
        writer = viewModelScope.launch {
            // Keep the write chain ordered even if another keystroke cancels this waiter.
            withContext(NonCancellable) { previous?.join() }
            delay(150)
            try { drafts.write(draft) }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { mutable.value = mutable.value.copy(message = R.string.node_edit_draft_error) }
        }
    }

    fun reload(discard: Boolean = true) {
        if (mutable.value.saving || mutable.value.completed || loader?.isActive == true) return
        mutable.value = mutable.value.copy(loading = true)
        loader = viewModelScope.launch {
            writer?.cancelAndJoin()
            try {
                if (discard) drafts.clear()
                val node = load(nodeId)
                if (node == null) {
                    mutable.value = NodeEditState(loading = false, missing = true)
                    return@launch
                }
                var warning: Int? = null
                val stored = try { drafts.read()?.takeIf { it.nodeId == nodeId } }
                catch (e: CancellationException) { throw e }
                catch (_: Exception) { warning = R.string.node_edit_draft_error; null }
                val draft = NodeEditDraft(node, stored?.edits.orEmpty(), stored?.fingerprint ?: NodeDraftStore.fingerprint(node))
                val remote = node.subscriptionId > 0 && isRemote(node.subscriptionId)
                syncTextInputs(draft)
                mutable.value = NodeEditState(
                    draft = draft, loading = false,
                    remote = remote,
                    conflict = stored != null && stored.fingerprint != NodeDraftStore.fingerprint(node),
                    message = warning
                )
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { mutable.value = mutable.value.copy(loading = false, message = R.string.operation_failed) }
        }
    }

    fun save() {
        // Snapshot observers are asynchronous; saving must include the latest keystroke.
        flushTextInputs()
        val current = mutable.value
        val draft = current.draft ?: return
        if (current.loading || current.saving || current.completed || current.conflict || current.missing || !draft.changed || draft.errors().isNotEmpty()) return
        mutable.value = current.copy(saving = true, message = null, details = null)
        viewModelScope.launch {
            writer?.cancelAndJoin()
            try {
                drafts.write(draft)
                when (update(draft.node(), draft.original)) {
                    NodeUpdateResult.SAVED -> {
                        try { drafts.clear() }
                        catch (e: CancellationException) { throw e }
                        catch (_: Exception) {
                            // The node is committed. Draft cleanup is best-effort after a successful save.
                        }
                        mutable.value = mutable.value.copy(completed = true)
                    }
                    NodeUpdateResult.NOT_FOUND -> mutable.value = mutable.value.copy(missing = true)
                    NodeUpdateResult.CONFLICT -> mutable.value = mutable.value.copy(conflict = true)
                }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) {
                mutable.value = mutable.value.copy(message = R.string.operation_failed, details = errorMessage(e))
            } finally { mutable.value = mutable.value.copy(saving = false) }
        }
    }

    fun discardAndClose() {
        if (mutable.value.saving || mutable.value.completed) return
        mutable.value = mutable.value.copy(saving = true)
        viewModelScope.launch {
            loader?.cancelAndJoin()
            writer?.cancelAndJoin()
            try {
                drafts.clear()
                mutable.value = mutable.value.copy(completed = true)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                mutable.value = mutable.value.copy(message = R.string.node_edit_draft_error)
            } finally { mutable.value = mutable.value.copy(saving = false) }
        }
    }

    fun dismissMessage() { mutable.value = mutable.value.copy(message = null, details = null) }
}
