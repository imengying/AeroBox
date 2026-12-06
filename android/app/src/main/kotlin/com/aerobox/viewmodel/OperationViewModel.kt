package com.aerobox.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import com.aerobox.utils.AppLocaleManager
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Shared operation feedback for screens that submit one mutation or file transfer at a time. */
abstract class OperationViewModel(application: Application) : AndroidViewModel(application) {
    private val operations = UiOperationState()
    val busy = operations.busy
    private val _message = MutableStateFlow<String?>(null)
    val message = _message.asStateFlow()

    fun dismissMessage() { _message.value = null }

    protected fun runOperation(action: suspend () -> Unit) {
        if (busy.value) return
        // Reserve the busy state before another button event can submit work.
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val context = AppLocaleManager.localizedContext(getApplication())
            operations.run { withContext(Dispatchers.IO) { action() } }
                .onSuccess { _message.value = context.getString(R.string.operation_complete) }
                .onFailure { error ->
                    val details = if (error is LocalizedException) error.resolveMessage(context) else error.message.orEmpty()
                    _message.value = "${context.getString(R.string.operation_failed)}: $details"
                }
        }
    }
}
