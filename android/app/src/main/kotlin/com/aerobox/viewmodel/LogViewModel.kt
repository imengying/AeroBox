package com.aerobox.viewmodel

import android.app.Application
import android.net.Uri

class LogViewModel(
    application: Application,
    private val export: suspend (Uri) -> Unit
) : OperationViewModel(application) {
    fun exportDiagnostics(uri: Uri) = runOperation { export(uri) }
}
