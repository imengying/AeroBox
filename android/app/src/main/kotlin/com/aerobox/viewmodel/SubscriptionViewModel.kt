package com.aerobox.viewmodel

import android.app.Application
import android.net.Uri
import androidx.core.net.toUri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.aerobox.R
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import com.aerobox.data.repository.ImportGroupTarget
import com.aerobox.data.repository.PreparedLocalImport
import com.aerobox.data.repository.SubscriptionRepository
import com.aerobox.utils.AppLocaleManager
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

// Content that was successfully parsed but is waiting for the user to choose a
// target local group. The UI observes this and shows GroupPickerDialog.
data class PendingImport(
    val prepared: PreparedLocalImport,
    val suggestedName: String
) {
    val nodeCount: Int get() = prepared.nodes.size
}

// A subscription URL was detected via QR scan or external intent. We defer the
// actual fetch/import until the user confirms (and potentially renames it) in
// the subscription editor dialog.
data class PendingSubscriptionLink(
    val url: String,
    val suggestedName: String,
    val autoUpdate: Boolean,
    val updateInterval: Long
)

class SubscriptionViewModel(application: Application, private val repository: SubscriptionRepository) : AndroidViewModel(application) {
    private companion object {
        private val HTTP_PROXY_QUERY_KEYS = setOf(
            "skip-cert-verify",
            "skip_cert_verify",
            "skipCertVerify",
            "allow-insecure",
            "allow_insecure",
            "allowInsecure",
            "insecure",
            "uot",
            "udp_over_tcp",
            "udp-over-tcp",
            "tcp_fast_open",
            "tcp-fast-open",
            "tfo",
            "bind_interface",
            "bind-interface",
            "connect_timeout",
            "connect-timeout"
        )
    }

    private val appContext = application.applicationContext
    private val messages = SubscriptionMessages(appContext)

    val subscriptions = repository.getAllSubscriptions()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val localGroups = repository.getLocalGroups()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), emptyList())

    val ungroupedNodeCount = repository.observeUngroupedNodeCount()
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    private val operations = UiOperationState()
    val isLoading: StateFlow<Boolean> = operations.busy

    private val _uiMessage = MutableSharedFlow<String>(extraBufferCapacity = 1)
    val uiMessage: SharedFlow<String> = _uiMessage.asSharedFlow()

    private val _pendingImport = MutableStateFlow<PendingImport?>(null)
    val pendingImport: StateFlow<PendingImport?> = _pendingImport.asStateFlow()

    private val _pendingSubscriptionLink = MutableStateFlow<PendingSubscriptionLink?>(null)
    val pendingSubscriptionLink: StateFlow<PendingSubscriptionLink?> =
        _pendingSubscriptionLink.asStateFlow()

    suspend fun addSubscription(
        name: String,
        url: String,
        autoUpdate: Boolean,
        updateInterval: Long
    ): String? {
        if (!repository.isValidRemoteSubscriptionUrl(url)) {
            return appString(R.string.subscription_link_invalid)
        }
        return operations.run {
            repository.addSubscription(name, url, autoUpdate, updateInterval)
        }.fold(
            onSuccess = { result ->
                val message = messages.importResult(result)
                if (result.error != null || result.nodeCount == 0) message else {
                    _uiMessage.tryEmit(message)
                    null
                }
            },
            onFailure = { appString(R.string.import_subscription_failed, messages.describeError(it)) }
        )
    }

    fun deleteSubscription(subscription: Subscription) = launchOperation {
        repository.deleteSubscription(subscription)
        val tag = appString(
            if (subscription.isLocalGroup()) R.string.group_noun else R.string.subscription_noun
        )
        _uiMessage.tryEmit(appString(R.string.deleted_item_format, tag, subscription.name))
    }

    fun reorderSubscriptions(orderedSubscriptions: List<Subscription>) = launchOperation {
        repository.reorderSubscriptions(orderedSubscriptions)
    }

    suspend fun editSubscription(
        subscription: Subscription,
        name: String,
        url: String,
        autoUpdate: Boolean,
        updateInterval: Long
    ): String? {
        val isLocal = subscription.isLocalGroup()
        if (!isLocal && !repository.isValidRemoteSubscriptionUrl(url)) {
            return appString(R.string.subscription_link_invalid)
        }
        return operations.run {
            repository.updateSubscriptionDetails(
                subscription = subscription,
                name = name.ifBlank { subscription.name },
                url = url,
                autoUpdate = autoUpdate,
                updateInterval = updateInterval
            )
        }.fold(
            onSuccess = {
                val tag = appString(if (isLocal) R.string.group_noun else R.string.subscription_noun)
                _uiMessage.tryEmit(appString(R.string.modified_item_format, tag, name.ifBlank { subscription.name }))
                null
            },
            onFailure = { appString(R.string.operation_failed) + ": " + messages.describeError(it) }
        )
    }

    fun updateSubscription(subscription: Subscription) {
        if (subscription.isLocalGroup()) {
            _uiMessage.tryEmit(appString(R.string.local_group_no_refresh))
            return
        }
        launchOperation(R.string.update_subscription_failed) {
            val result = repository.updateSubscription(subscription)
            _uiMessage.tryEmit(messages.updateResult(subscription.name, result))
        }
    }

    fun updateAllSubscriptions() = launchOperation(R.string.update_subscription_failed) {
        val refreshable = subscriptions.value.filterNot { it.isLocalGroup() }
        if (refreshable.isEmpty()) {
            _uiMessage.tryEmit(appString(R.string.no_refreshable_subscription))
        } else {
            _uiMessage.tryEmit(messages.updateAll(repository.refreshAllSubscriptions(refreshable)))
        }
    }

    // Handles QR scan results and external VIEW intents. Subscription URLs are
    // surfaced via [pendingSubscriptionLink] so the user can edit the name
    // before committing. Inline node content goes via [pendingImport] for
    // group selection.
    fun importExternalSource(
        source: String,
        nameHint: String = "",
        autoUpdate: Boolean = true,
        updateInterval: Long = SubscriptionRepository.DEFAULT_UPDATE_INTERVAL_MS
    ) {
        val trimmedSource = source.trim()
        if (trimmedSource.isBlank()) {
            _uiMessage.tryEmit(appString(R.string.import_empty_content))
            return
        }

        if (shouldDeferToSubscriptionEntry(trimmedSource)) {
            _pendingSubscriptionLink.value = PendingSubscriptionLink(
                url = trimmedSource,
                suggestedName = nameHint.trim(),
                autoUpdate = autoUpdate,
                updateInterval = updateInterval
            )
            return
        }

        viewModelScope.launch {
            operations.run { repository.prepareLocalImport(trimmedSource, nameHint.trim()) }
                .onSuccess { prepared ->
                    _pendingImport.value = PendingImport(
                        prepared = prepared,
                        suggestedName = nameHint.trim().ifBlank { prepared.resolvedName.orEmpty() }
                    )
                }
                .onFailure { error ->
                    if (repository.isValidRemoteSubscriptionUrl(trimmedSource)) {
                        _pendingSubscriptionLink.value = PendingSubscriptionLink(
                            url = trimmedSource,
                            suggestedName = nameHint.trim(),
                            autoUpdate = autoUpdate,
                            updateInterval = updateInterval
                        )
                    } else {
                        _uiMessage.tryEmit(appString(R.string.import_failed, messages.describeError(error)))
                    }
                }
        }
    }

    // Called from NodeImportDialog — user has already picked a target in-dialog,
    // so this runs prepare + commit without a separate picker step.
    fun importNodeContent(
        source: String,
        target: ImportGroupTarget
    ) {
        val trimmedSource = source.trim()
        if (trimmedSource.isBlank()) {
            _uiMessage.tryEmit(appString(R.string.node_empty_content))
            return
        }
        if (shouldDeferToSubscriptionEntry(trimmedSource)) {
            _uiMessage.tryEmit(appString(R.string.node_content_use_subscription_entry))
            return
        }
        viewModelScope.launch {
            operations.run {
                val prepared = repository.prepareLocalImport(trimmedSource, nameHintFrom(target))
                repository.commitLocalImport(prepared, target)
            }
                .onSuccess { importResult ->
                    _uiMessage.tryEmit(messages.importResult(importResult))
                }
                .onFailure { error ->
                    if (repository.isValidRemoteSubscriptionUrl(trimmedSource)) {
                        _uiMessage.tryEmit(appString(R.string.node_content_use_subscription_entry))
                    } else {
                        _uiMessage.tryEmit(appString(R.string.import_failed, messages.describeError(error)))
                    }
                }
        }
    }

    fun importLocalFile(uri: Uri) = launchOperation(R.string.import_local_file_failed) {
        val prepared = repository.prepareLocalFile(uri)
        _pendingImport.value = PendingImport(
            prepared = prepared,
            suggestedName = prepared.resolvedName.orEmpty()
        )
    }

    fun confirmPendingImport(target: ImportGroupTarget) {
        val current = _pendingImport.value ?: return
        _pendingImport.value = null
        launchOperation(R.string.import_failed) {
            _uiMessage.tryEmit(messages.importResult(repository.commitLocalImport(current.prepared, target)))
        }
    }

    fun cancelPendingImport() {
        _pendingImport.value = null
    }

    fun cancelPendingSubscriptionLink(expected: PendingSubscriptionLink) {
        _pendingSubscriptionLink.compareAndSet(expected, null)
    }

    private fun nameHintFrom(target: ImportGroupTarget): String {
        return when (target) {
            is ImportGroupTarget.New -> target.name
            is ImportGroupTarget.Existing -> ""
            is ImportGroupTarget.Ungrouped -> ""
        }
    }

    private fun shouldDeferToSubscriptionEntry(source: String): Boolean {
        return repository.isValidRemoteSubscriptionUrl(source) && !looksLikeHttpProxyNode(source)
    }

    private fun looksLikeHttpProxyNode(source: String): Boolean {
        val parsed = runCatching { source.toUri() }.getOrNull() ?: return false
        val scheme = parsed.scheme?.lowercase()
        if (scheme != "http" && scheme != "https") return false
        if (parsed.encodedAuthority.orEmpty().contains('@')) return true
        val path = parsed.encodedPath.orEmpty()
        val hasNoPath = path.isBlank() || path == "/"
        if (hasNoPath && !parsed.fragment.isNullOrBlank()) return true
        return runCatching {
            parsed.queryParameterNames.any { key ->
                HTTP_PROXY_QUERY_KEYS.any { it.equals(key, ignoreCase = true) }
            }
        }.getOrDefault(false)
    }

    private fun launchOperation(errorPrefix: Int = R.string.operation_failed, action: suspend () -> Unit) {
        viewModelScope.launch {
            operations.run(action).onFailure {
                val detail = messages.describeError(it)
                _uiMessage.tryEmit(if (errorPrefix == R.string.operation_failed) {
                    "${appString(errorPrefix)}: $detail"
                } else appString(errorPrefix, detail))
            }
        }
    }

    private fun appString(resId: Int, vararg formatArgs: Any) =
        AppLocaleManager.string(appContext, resId, *formatArgs)
}
