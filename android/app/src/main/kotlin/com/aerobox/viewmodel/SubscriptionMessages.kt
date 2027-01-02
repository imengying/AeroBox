package com.aerobox.viewmodel

import android.content.Context
import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import com.aerobox.core.subscription.ParseDiagnostics
import com.aerobox.data.repository.NoValidNodesException
import com.aerobox.data.repository.SubscriptionImportResult
import com.aerobox.data.repository.SubscriptionRepository
import com.aerobox.data.repository.SubscriptionUpdateResult
import com.aerobox.data.repository.SubscriptionUpdateSummary
import com.aerobox.utils.AppLocaleManager
import java.io.IOException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLPeerUnverifiedException

/** Presentation of subscription outcomes; importing and storage stay in the repository. */
internal class SubscriptionMessages(private val context: Context) {
    fun importResult(result: SubscriptionImportResult): String {
        val error = result.error
        if (error == null && result.nodeCount > 0) {
            val successPrefix = if (result.subscriptionId == 0L) {
                appCountString(
                    R.plurals.import_success_ungrouped_format,
                    result.nodeCount
                )
            } else {
                appCountString(
                    R.plurals.import_success_with_count_format,
                    result.nodeCount
                )
            }
            return buildString {
                append(successPrefix)
                if (result.metadataFromHeader) {
                    append(appString(R.string.import_success_metadata_suffix))
                }
            }
        }

        val detail = when {
            error?.message == SubscriptionRepository.NO_VALID_NODES_ERROR ->
                friendlyNoValidNodesMessage(result.diagnostics)

            error?.message == SubscriptionRepository.LOCAL_GROUP_TARGET_INVALID_ERROR ->
                appString(R.string.import_fail_local_group_target)

            error?.message == SubscriptionRepository.INVALID_SUBSCRIPTION_URL_ERROR ->
                appString(R.string.subscription_link_invalid)

            error != null ->
                describeError(error)

            else ->
                friendlyNoValidNodesMessage(result.diagnostics)
        }
        return appString(R.string.import_failed, detail)
    }

    fun describeError(error: Throwable): String {
        return when (error) {
            is LocalizedException -> error.resolveMessage(context)
            is NoValidNodesException -> friendlyNoValidNodesMessage(error.diagnostics)
            is IllegalArgumentException ->
                when (error.message) {
                    SubscriptionRepository.INVALID_SUBSCRIPTION_URL_ERROR ->
                        appString(R.string.subscription_link_invalid)
                    else -> error.message?.takeIf { it.isNotBlank() }
                        ?: appString(R.string.operation_failed)
                }
            is IllegalStateException ->
                when (error.message) {
                    SubscriptionRepository.NO_VALID_NODES_ERROR ->
                        appString(R.string.error_no_valid_nodes)
                    SubscriptionRepository.LOCAL_GROUP_TARGET_INVALID_ERROR ->
                        appString(R.string.import_fail_local_group_target)
                    else -> error.message?.takeIf { it.isNotBlank() }
                        ?: appString(R.string.operation_failed)
                }
            is IOException -> describeNetworkError(error)
            else -> error.message?.takeIf { it.isNotBlank() }
                ?: error.toString().takeIf { it.isNotBlank() }
                ?: appString(R.string.operation_failed)
        }
    }

    private fun describeNetworkError(error: IOException): String {
        val text = error.message.orEmpty().trim()
        if (text == SubscriptionRepository.SUBSCRIPTION_RESPONSE_TOO_LARGE_ERROR) {
            return appString(R.string.subscription_response_too_large)
        }
        if (text.startsWith("HTTP ") && text.substring(5).all { it.isDigit() } && text.length > 5) {
            return text
        }
        val causes = buildString {
            var current: Throwable? = error
            var depth = 0
            while (current != null && depth < 8) {
                append(current.message.orEmpty().lowercase())
                append(' ')
                current = current.cause?.takeIf { it !== current }
                depth++
            }
        }
        return when {
            error is SocketTimeoutException ||
                (error is InterruptedIOException && causes.contains("timeout")) ||
                causes.contains("timed out") ->
                appString(R.string.error_network_timeout)
            error is UnknownHostException ->
                appString(R.string.error_network_dns)
            error is SSLPeerUnverifiedException || hasCause<CertificateException>(error) || causes.contains("certificate") ->
                appString(R.string.error_network_tls_cert)
            error is SSLException ->
                appString(R.string.error_network_tls)
            causes.contains("refused") ->
                appString(R.string.error_network_refused)
            causes.contains("reset") ->
                appString(R.string.error_network_reset)
            error is ConnectException ->
                appString(R.string.error_network_connect)
            else ->
                appString(R.string.error_network_request_failed)
        }
    }

    private inline fun <reified T : Throwable> hasCause(error: Throwable): Boolean {
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth < 8) {
            if (current is T) return true
            current = current.cause?.takeIf { it !== current }
            depth++
        }
        return false
    }

    private fun friendlyNoValidNodesMessage(diagnostics: ParseDiagnostics): String {
        val hints = diagnostics.reasonCounts.entries
            .sortedByDescending { it.value }
            .mapNotNull { (reason, _) -> diagnosticsHint(reason) }
            .distinct()
            .take(2)

        return if (hints.isEmpty()) {
            appString(R.string.error_no_valid_nodes)
        } else {
            appString(R.string.error_no_valid_nodes_hints_format, hints.joinToString("；"))
        }
    }

    private fun diagnosticsHint(reason: String): String? {
        if (reason.startsWith("invalid_node_option:")) {
            return appString(R.string.diag_invalid_node_option, reason.substringAfter(':'))
        }
        val resId = when (reason) {
            "unsupported_subscription_content",
            "invalid_json_content" -> R.string.diag_unsupported_subscription_content

            "unsupported_json_type" -> R.string.diag_unsupported_type_or_scheme

            "missing_json_endpoint" -> R.string.diag_missing_endpoint

            "invalid_json_item",
            "unrepresentable_bandwidth" -> R.string.diag_invalid_item

            "informational_entry",
            "duplicate_entry" -> return null

            else -> return reason.takeIf { it.isNotBlank() }
        }
        return appString(resId)
    }

    fun updateResult(
        subscriptionName: String,
        result: SubscriptionUpdateResult
    ): String {
        val summaryText = formatSummary(result.summary)
        return buildString {
            append(appString(R.string.subscription_update_complete_format, subscriptionName))
            if (summaryText.isNotBlank()) {
                append(appString(R.string.subscription_update_summary_paren_format, summaryText))
            }
            if (result.metadataFromHeader) {
                append(appString(R.string.subscription_update_metadata_single_suffix))
            }
        }
    }

    private fun formatSummary(summary: SubscriptionUpdateSummary): String {
        return if (summary.changedCount == 0) {
            appString(R.string.summary_no_change)
        } else {
            appString(
                R.string.summary_changes_format,
                summary.addedCount,
                summary.updatedCount,
                summary.deletedCount
            )
        }
    }

    fun updateAll(results: List<Result<SubscriptionUpdateResult>>): String {
        val successResults = results.mapNotNull { it.getOrNull() }
        val successCount = successResults.size
        val failCount = results.size - successCount
        val lastError = results.asReversed().firstNotNullOfOrNull { it.exceptionOrNull() }
        val addedCount = successResults.sumOf { it.summary.addedCount }
        val updatedCount = successResults.sumOf { it.summary.updatedCount }
        val deletedCount = successResults.sumOf { it.summary.deletedCount }
        val metadataCount = successResults.count { it.metadataFromHeader }
        return buildString {
            append(if (failCount == 0) {
                appCountString(R.plurals.subscription_update_complete_all_format,
                    successCount, addedCount, updatedCount, deletedCount)
            } else {
                appString(R.string.subscription_update_partial_fail_format,
                    successCount, failCount, addedCount, updatedCount, deletedCount)
            })
            if (metadataCount > 0) {
                append(appCountString(R.plurals.subscription_update_metadata_suffix, metadataCount))
            }
            if (failCount > 0 && lastError != null) {
                append(appString(R.string.subscription_update_partial_fail_error_suffix, describeError(lastError)))
            }
        }
    }

    private fun appString(resId: Int, vararg formatArgs: Any) =
        AppLocaleManager.string(context, resId, *formatArgs)

    private fun appCountString(resId: Int, quantity: Int, vararg formatArgs: Any) =
        AppLocaleManager.countString(context, resId, quantity, *formatArgs)
}
