package com.aerobox.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.createSavedStateHandle
import androidx.lifecycle.viewmodel.CreationExtras
import com.aerobox.appContainer
import com.aerobox.data.repository.AppListRepository
import com.aerobox.data.repository.AppUpdateRepository
import com.aerobox.core.errors.LocalizedException
import com.aerobox.core.logging.DiagnosticReport
import com.aerobox.core.native.RustCore
import com.aerobox.service.VpnStateManager
import com.aerobox.data.repository.DocumentIo
import com.aerobox.viewmodel.nodeeditor.NodeDraftStore
import com.aerobox.utils.PreferenceManager
import kotlinx.coroutines.flow.first
import java.io.File
import java.util.UUID

object AppViewModelFactory : ViewModelProvider.Factory {
    override fun <T : ViewModel> create(modelClass: Class<T>, extras: CreationExtras): T {
        val application = requireNotNull(extras[ViewModelProvider.AndroidViewModelFactory.APPLICATION_KEY])
        val dependencies = application.appContainer
        val model = when (modelClass) {
            HomeViewModel::class.java -> HomeViewModel(application, dependencies.database.proxyNodeDao(),
                dependencies.vpnRepository, dependencies.subscriptionRepository)
            SubscriptionViewModel::class.java -> SubscriptionViewModel(application, dependencies.subscriptionRepository)
            SettingsViewModel::class.java -> SettingsViewModel(application, dependencies.vpnRepository,
                AppListRepository(application), AppUpdateRepository())
            PerAppSelectionViewModel::class.java -> {
                val savedState = extras.createSavedStateHandle()
                val token = savedState.get<String>("app_selection_file")?.takeIf(DraftFileTokens::isValidToken)
                    ?: UUID.randomUUID().toString().also { savedState["app_selection_file"] = it }
                PerAppSelectionViewModel(
                    load = { PreferenceManager.perAppProxyPackagesFlow(application).first() },
                    apply = { draft ->
                        dependencies.vpnRepository.runtimeSettings.update(
                            readCurrent = { PreferenceManager.perAppProxyPackagesFlow(application).first() },
                            persist = { PreferenceManager.setPerAppProxyPackages(application, it) },
                            transform = draft::applyTo
                        ).applied
                    },
                    drafts = AppSelectionDraftStore(File(application.noBackupFilesDir, "app-selections/$token"))
                )
            }
            GroupNodesViewModel::class.java -> GroupNodesViewModel(application, dependencies.subscriptionRepository)
            BackupViewModel::class.java -> BackupViewModel(application, dependencies.backupRepository)
            LogViewModel::class.java -> LogViewModel(application) { uri ->
                val settings = PreferenceManager.readVpnConfigPreferences(application)
                val report = DiagnosticReport.capture(application, VpnStateManager.vpnState.value, settings, RustCore.version.value)
                DocumentIo.write(application, uri, report)
            }
            NodeEditViewModel::class.java -> {
                val savedState = extras.createSavedStateHandle()
                val token = savedState.get<String>("node_draft_file")?.takeIf(DraftFileTokens::isValidToken)
                    ?: UUID.randomUUID().toString().also { savedState["node_draft_file"] = it }
                NodeEditViewModel(
                    nodeId = requireNotNull(savedState.get<Long>("nodeId")),
                    load = dependencies.database.proxyNodeDao()::getNodeById,
                    isRemote = { id -> dependencies.database.subscriptionDao().getById(id)?.url?.isNotBlank() == true },
                    update = dependencies.subscriptionRepository::updateNode,
                    drafts = NodeDraftStore(File(application.noBackupFilesDir, "node-drafts/$token")),
                    errorMessage = { if (it is LocalizedException) it.resolveMessage(application) else it.message.orEmpty() }
                )
            }
            else -> error("Unsupported ViewModel: ${modelClass.name}")
        }
        return modelClass.cast(model)!!
    }
}
