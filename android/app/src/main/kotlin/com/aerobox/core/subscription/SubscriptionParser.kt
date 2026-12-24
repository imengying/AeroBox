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
    fun withIgnored(reason: String, count: Int = 1): ParseDiagnostics {
        if (count <= 0) return this
        val normalized = reason.trim().ifEmpty { "unknown_reason" }
        return copy(
            reasonCounts = reasonCounts + (normalized to ((reasonCounts[normalized] ?: 0) + count))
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
            if (normalized.isBlank()) {
                return@runCatching ParsedSubscription(emptyList())
            }

            val outcome = RustCoreNative.parseSubscription(normalized, stripLocalPaths)
            val batch = JsonNodeParser.fromFlatJsonArray(
                outcome.getJSONArray("flat_nodes"),
                outcome.optJSONObject("flat_ignored")
            )
            var diagnostics = batch.diagnostics

            val skipped = outcome.optJSONArray("skipped")
            if (skipped != null) {
                for (index in 0 until skipped.length()) {
                    val entry = skipped.optJSONObject(index) ?: continue
                    val reason = entry.optString("reason", "").trim()
                    if (reason.isNotEmpty()) {
                        diagnostics = diagnostics.withIgnored(reason)
                    }
                }
            }

            val informational = outcome.optJSONArray("informational")
            val infoCount = informational?.length() ?: 0
            if (infoCount > 0 && informational != null) {
                val names = (0 until infoCount).mapNotNull { index ->
                    informational.optString(index, "").takeIf(String::isNotEmpty)
                }
                runCatching {
                    Log.i(TAG, "Filtered $infoCount informational nodes: ${names.joinToString()}")
                }
            }

            val dedupedNodes = batch.nodes.distinctBy { it.connectionFingerprint() }
            val duplicateCount = (batch.nodes.size - dedupedNodes.size).coerceAtLeast(0)
            val finalDiagnostics = diagnostics
                .withIgnored("informational_entry", infoCount)
                .withIgnored("duplicate_entry", duplicateCount)

            ParsedSubscription(
                nodes = dedupedNodes,
                trafficBytes = if (outcome.isNull("traffic_bytes")) 0L else outcome.optLong("traffic_bytes", 0L),
                expireTimestamp = if (outcome.isNull("expire_timestamp_millis")) 0L else outcome.optLong("expire_timestamp_millis", 0L),
                diagnostics = finalDiagnostics
            )
        }.getOrElse { error ->
            runCatching { Log.e(TAG, "Failed to parse subscription content", error) }
            ParsedSubscription(emptyList())
        }
    }
}
