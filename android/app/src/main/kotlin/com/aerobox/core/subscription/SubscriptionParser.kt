package com.aerobox.core.subscription

import android.util.Log
import com.aerobox.core.`native`.RustCoreNative
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.connectionFingerprint
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class ParsedSubscription(
    val nodes: List<ProxyNode>,
    val trafficBytes: Long = 0,
    val expireTimestamp: Long = 0,
    val diagnostics: ParseDiagnostics = ParseDiagnostics()
)

data class ParseDiagnostics(
    val reasonCounts: Map<String, Int> = emptyMap()
) {
    fun withIgnored(reason: String, count: Int): ParseDiagnostics {
        if (count <= 0) return this
        return copy(
            reasonCounts = reasonCounts + (reason to ((reasonCounts[reason] ?: 0) + count))
        )
    }
}

object SubscriptionParser {
    private const val TAG = "SubscriptionParser"

    suspend fun parseSubscriptionContent(
        content: String,
        stripLocalPaths: Boolean = false
    ): ParsedSubscription = withContext(Dispatchers.Default) {
        runCatching {
            val normalized = content.trim()
            if (normalized.isEmpty()) {
                return@runCatching ParsedSubscription(emptyList())
            }

            val outcome = RustCoreNative.parseSubscription(normalized, stripLocalPaths)
            val batch = JsonNodeParser.decodeFlatBatch(outcome)
            val dedupedNodes = batch.nodes.distinctBy { it.connectionFingerprint() }
            val duplicateCount = batch.nodes.size - dedupedNodes.size

            ParsedSubscription(
                nodes = dedupedNodes,
                trafficBytes = outcome.optLong("traffic_bytes", 0L),
                expireTimestamp = outcome.optLong("expire_timestamp_millis", 0L),
                diagnostics = batch.diagnostics.withIgnored("duplicate_entry", duplicateCount)
            )
        }.getOrElse { error ->
            Log.e(TAG, "Failed to parse subscription content", error)
            ParsedSubscription(emptyList())
        }
    }
}
