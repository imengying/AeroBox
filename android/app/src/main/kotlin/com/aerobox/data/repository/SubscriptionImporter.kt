package com.aerobox.data.repository

import android.content.Context
import android.net.Uri
import com.aerobox.core.subscription.ParseDiagnostics
import com.aerobox.core.subscription.SubscriptionParser
import com.aerobox.core.subscription.SubscriptionMetadataParser
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.Subscription
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class SubscriptionImportResult(
    val subscriptionId: Long,
    val nodeCount: Int,
    val error: Throwable? = null,
    val metadataFromHeader: Boolean = false,
    val diagnostics: ParseDiagnostics = ParseDiagnostics()
)

enum class NodeUpdateResult { SAVED, NOT_FOUND, CONFLICT }

// Result of parsing inline content (local file / pasted text / single-node QR).
// Nodes are not yet assigned to a group — callers pair this with an
// [ImportGroupTarget] and call [SubscriptionRepository.commitLocalImport].
data class PreparedLocalImport(
    val nodes: List<ProxyNode>,
    val resolvedName: String?,
    val metadataFromHeader: Boolean,
    val diagnostics: ParseDiagnostics
)

// Picker result used by local file / paste / single-node QR import flows.
// Subscription-backed groups are not valid targets here (they are refreshed
// from their remote URL, which would drop user-imported nodes).
sealed class ImportGroupTarget {
    data object Ungrouped : ImportGroupTarget()
    data class Existing(val subscriptionId: Long) : ImportGroupTarget()
    data class New(val name: String) : ImportGroupTarget()
}

internal class NoValidNodesException(
    val diagnostics: ParseDiagnostics
) : IllegalStateException(SubscriptionRepository.NO_VALID_NODES_ERROR)

internal data class PreparedSubscriptionImport(
    val nodes: List<ProxyNode>,
    val trafficBytes: Long,
    val expireTimestamp: Long,
    val metadataFromHeader: Boolean,
    val diagnostics: ParseDiagnostics,
    val resolvedName: String? = null,
    val resolvedUrl: String? = null,
    val resolvedUpdateInterval: Long? = null
)

internal class SubscriptionImporter(
    private val appContext: Context,
    private val downloader: SubscriptionDownloader
) {
    suspend fun prepareLocalImport(
        source: String,
        nameHint: String = ""
    ): PreparedLocalImport = withContext(Dispatchers.Default) {
        val metadata = SubscriptionMetadataParser.parse(source, sourceUrl = null, headers = null)
        val parsed = SubscriptionParser.parseSubscriptionContent(
            metadata.sanitizedContent,
            stripLocalPaths = true
        )
        if (parsed.nodes.isEmpty()) throw NoValidNodesException(parsed.diagnostics)
        PreparedLocalImport(
            nodes = parsed.nodes,
            resolvedName = metadata.profileTitle ?: nameHint.takeIf { it.isNotBlank() },
            metadataFromHeader = metadata.userInfo != null,
            diagnostics = parsed.diagnostics
        )
    }

    suspend fun prepareLocalFile(uri: Uri): PreparedLocalImport {
        val document = LocalSubscriptionDocument.read(appContext, uri)
        val prepared = prepareLocalImport(document.content, document.nameHint)
        return prepared.copy(resolvedName = document.nameHint.takeIf { it.isNotBlank() } ?: prepared.resolvedName)
    }

    suspend fun prepareRemote(url: String): PreparedSubscriptionImport {
        val trimmedUrl = url.trim()
        if (!SubscriptionMetadataParser.isValidRemoteSubscriptionUrl(trimmedUrl)) {
            throw IllegalArgumentException(SubscriptionRepository.INVALID_SUBSCRIPTION_URL_ERROR)
        }
        val fetchResult = downloader.fetch(trimmedUrl)
        return withContext(Dispatchers.Default) {
            val metadata = SubscriptionMetadataParser.parse(
                source = fetchResult.content,
                sourceUrl = trimmedUrl,
                headers = fetchResult.headers
            )
            val parsed = SubscriptionParser.parseSubscriptionContent(
                metadata.sanitizedContent,
                stripLocalPaths = true
            )
            if (parsed.nodes.isEmpty()) {
                throw NoValidNodesException(parsed.diagnostics)
            }
            val userInfo = metadata.userInfo
            val remainingBytes = userInfo?.remainingBytes()
            val expireTimestamp = userInfo?.expireTimestamp
            PreparedSubscriptionImport(
                nodes = parsed.nodes,
                trafficBytes = remainingBytes ?: parsed.trafficBytes,
                expireTimestamp = expireTimestamp ?: parsed.expireTimestamp,
                metadataFromHeader = remainingBytes != null || expireTimestamp != null,
                diagnostics = parsed.diagnostics,
                resolvedName = metadata.profileTitle,
                resolvedUrl = metadata.canonicalUrl,
                resolvedUpdateInterval = metadata.updateIntervalMs
            )
        }
    }

}
