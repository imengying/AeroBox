package com.aerobox.viewmodel

import android.app.Application
import android.net.Uri
import com.aerobox.data.repository.BackupRepository

class BackupViewModel(
    application: Application,
    private val repository: BackupRepository
) : OperationViewModel(application) {
    fun exportBackup(uri: Uri) = runOperation { repository.export(uri) }
    fun restoreBackup(uri: Uri) = runOperation { repository.restore(uri) }
}
