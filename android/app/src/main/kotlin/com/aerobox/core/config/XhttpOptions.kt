package com.aerobox.core.config

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/** Shared XHTTP transport option normalization for parsers, editor validation, and config generation. */
internal object XhttpOptions {
    val supportedModes = listOf("auto", "packet-up", "stream-up", "stream-one")
    val supportedHttpVersions = listOf("auto", "h1", "h2", "h3")

    private val extraKeyAliases = mapOf(
        "x_padding_bytes" to "x_padding_bytes",
        "xpaddingbytes" to "x_padding_bytes",
        "sc_max_each_post_bytes" to "sc_max_each_post_bytes",
        "scmaxeachpostbytes" to "sc_max_each_post_bytes",
        "sc_min_posts_interval_ms" to "sc_min_posts_interval_ms",
        "scminpostsintervalms" to "sc_min_posts_interval_ms",
        "no_grpc_header" to "no_grpc_header",
        "nogrpcheader" to "no_grpc_header",
        "download_idle_timeout_secs" to "download_idle_timeout_secs",
        "downloadidletimeoutsecs" to "download_idle_timeout_secs",
        "packet_pipeline_depth" to "packet_pipeline_depth",
        "packetpipelinedepth" to "packet_pipeline_depth",
        "limits" to "limits",
        "pool" to "pool",
        "session_id_placement" to "session_id_placement",
        "sessionidplacement" to "session_id_placement",
        "session_id_key" to "session_id_key",
        "sessionidkey" to "session_id_key",
        "seq_placement" to "seq_placement",
        "seqplacement" to "seq_placement",
        "seq_key" to "seq_key",
        "seqkey" to "seq_key",
        "uplink_http_method" to "uplink_http_method",
        "uplinkhttpmethod" to "uplink_http_method"
    )

    data class Extracted(
        val extra: String? = null,
        val headers: String? = null
    )

    fun canonicalExtraKey(raw: String): String? {
        val normalized = raw.trim().lowercase(Locale.ROOT).replace('-', '_')
        return extraKeyAliases[normalized]
    }

    /** Strictly parses editor/stored XHTTP extra JSON; rejects unknown or duplicate keys. */
    fun parseExtra(raw: String?): JSONObject? {
        val text = raw?.trim()?.takeIf(String::isNotEmpty) ?: return null
        require(text.startsWith("{")) { "XHTTP extra must be a JSON object" }
        val parsed = JSONObject(text)
        val entries = sortedMapOf<String, Any>()
        parsed.keys().forEach { key ->
            val value = parsed.get(key)
            if (value == JSONObject.NULL) return@forEach
            val target = canonicalExtraKey(key)
                ?: throw IllegalArgumentException("Unsupported XHTTP extra option: $key")
            require(target !in entries) { "Duplicate XHTTP extra option: $target" }
            entries[target] = normalizeJsonValue(target, value)
        }
        return toJsonObject(entries)
    }

    /** Extracts known XHTTP extra options (and optional headers for URI extra JSON). */
    fun extract(source: Any?, extractHeaders: Boolean = false): Extracted {
        if (source == null || source == JSONObject.NULL) return Extracted()
        val rawMap: Map<String, Any?> = when (source) {
            is String -> {
                val trimmed = source.trim()
                if (trimmed.isEmpty()) return Extracted()
                require(trimmed.startsWith("{")) { "XHTTP extra must be a JSON object" }
                val obj = JSONObject(trimmed)
                buildMap {
                    obj.keys().forEach { key -> put(key, obj.get(key)) }
                }
            }
            is JSONObject -> buildMap {
                source.keys().forEach { key -> put(key, source.get(key)) }
            }
            is Map<*, *> -> buildMap {
                source.forEach { (k, v) ->
                    val key = k?.toString()?.trim()?.takeIf(String::isNotEmpty) ?: return@forEach
                    put(key, v)
                }
            }
            else -> throw IllegalArgumentException("XHTTP options must be an object")
        }

        val entries = sortedMapOf<String, Any>()
        var headers: String? = null
        for ((key, value) in rawMap) {
            if (value == null || value == JSONObject.NULL) continue
            if (extractHeaders && key.equals("headers", ignoreCase = true)) {
                val normalized = toJsonValue(value, snakeCaseKeys = false)
                require(normalized is JSONObject) { "XHTTP headers must be an object" }
                if (normalized.length() > 0) {
                    headers = normalized.toString()
                }
                continue
            }
            val target = canonicalExtraKey(key) ?: continue
            require(target !in entries) { "Duplicate XHTTP extra option: $target" }
            val jsonValue = toJsonValue(value, snakeCaseKeys = target == "limits" || target == "pool")
            entries[target] = normalizeJsonValue(target, jsonValue)
        }
        return Extracted(
            extra = encodeCanonicalObject(entries),
            headers = headers
        )
    }

    private fun encodeCanonicalObject(entries: Map<String, Any>): String? {
        if (entries.isEmpty()) return null
        return entries.entries.joinToString(",", "{", "}") { (k, v) ->
            "${JSONObject.quote(k)}:${encodeCanonicalValue(v)}"
        }
    }

    private fun encodeCanonicalValue(value: Any): String = when (value) {
        is JSONObject -> {
            val sorted = sortedMapOf<String, Any>()
            value.keys().forEach { key ->
                val child = value.get(key)
                if (child != JSONObject.NULL) sorted[key] = child
            }
            encodeCanonicalObject(sorted) ?: "{}"
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { index ->
            val item = value.get(index)
            if (item == JSONObject.NULL) "null" else encodeCanonicalValue(item)
        }
        is String -> JSONObject.quote(value)
        is Boolean, is Number -> value.toString()
        else -> JSONObject.quote(value.toString())
    }

    private fun normalizeJsonValue(key: String, value: Any): Any {
        if (key == "limits" || key == "pool") {
            require(value is JSONObject) { "XHTTP $key must be an object" }
            val sorted = sortedMapOf<String, Any>()
            value.keys().forEach { childKey ->
                val childValue = value.get(childKey)
                if (childValue == JSONObject.NULL) return@forEach
                val normalizedKey = childKey.trim().lowercase(Locale.ROOT).replace('-', '_')
                require(normalizedKey !in sorted) { "Duplicate XHTTP $key option: $normalizedKey" }
                sorted[normalizedKey] = childValue
            }
            return JSONObject().apply { sorted.forEach { (k, v) -> put(k, v) } }
        }
        return value
    }

    private fun toJsonValue(value: Any, snakeCaseKeys: Boolean): Any = when (value) {
        is JSONObject -> if (!snakeCaseKeys) value else JSONObject().apply {
            value.keys().asSequence().sorted().forEach { key ->
                val item = value.get(key)
                if (item != JSONObject.NULL) {
                    put(key.trim().lowercase(Locale.ROOT).replace('-', '_'), toJsonValue(item, true))
                }
            }
        }
        is JSONArray -> value
        is Map<*, *> -> JSONObject().apply {
            val mapped = sortedMapOf<String, Any>()
            value.forEach { (k, v) ->
                if (v == null || v == JSONObject.NULL) return@forEach
                val rawKey = k?.toString()?.trim()?.takeIf(String::isNotEmpty) ?: return@forEach
                val key = if (snakeCaseKeys) rawKey.lowercase(Locale.ROOT).replace('-', '_') else rawKey
                mapped[key] = toJsonValue(v, snakeCaseKeys)
            }
            mapped.forEach { (k, v) -> put(k, v) }
        }
        is List<*> -> JSONArray().apply {
            value.forEach { item ->
                if (item != null && item != JSONObject.NULL) {
                    put(toJsonValue(item, snakeCaseKeys))
                }
            }
        }
        else -> value
    }

    private fun toJsonObject(entries: Map<String, Any>): JSONObject? {
        if (entries.isEmpty()) return null
        return JSONObject().apply {
            entries.forEach { (k, v) -> put(k, v) }
        }
    }
}
