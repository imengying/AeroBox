package com.aerobox.viewmodel

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.aerobox.data.repository.SubscriptionRepository
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

internal data class SubscriptionEditorInput(
    val name: String,
    val url: String,
    val autoUpdate: Boolean,
    val intervalMinutes: String
)

/** Keep failed input editable; close the dialog only after the repository accepts it. */
internal class SubscriptionEditorState(
    private val isLocalGroup: Boolean,
    initial: SubscriptionEditorInput
) {
    var input by mutableStateOf(initial)
        private set
    var submitting by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)
        private set

    val intervalValid: Boolean get() = isLocalGroup || !input.autoUpdate ||
        input.intervalMinutes.toLongOrNull()?.let {
            it in (SubscriptionRepository.MIN_UPDATE_INTERVAL_MS / 60_000)..(Long.MAX_VALUE / 60_000)
        } == true

    val canSubmit: Boolean get() = !submitting && intervalValid &&
        if (isLocalGroup) input.name.isNotBlank() else input.url.isNotBlank()

    fun edit(transform: (SubscriptionEditorInput) -> SubscriptionEditorInput) {
        if (submitting) return
        input = transform(input)
        error = null
    }

    suspend fun submit(save: suspend (String, String, Boolean, Long) -> String?): Boolean {
        if (!canSubmit) return false
        val submitted = input
        submitting = true
        error = null
        return try {
            val message = save(
                submitted.name.trim(),
                if (isLocalGroup) "" else submitted.url.trim(),
                !isLocalGroup && submitted.autoUpdate,
                if (!isLocalGroup && submitted.autoUpdate) submitted.intervalMinutes.toLong() * 60_000
                    else SubscriptionRepository.DEFAULT_UPDATE_INTERVAL_MS
            )
            currentCoroutineContext().ensureActive()
            error = message
            message == null
        } finally {
            submitting = false
        }
    }
}
