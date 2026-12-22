package com.aerobox.core.subscription

import com.aerobox.core.`native`.RustCoreNative
import okhttp3.Headers
import org.json.JSONArray
import org.json.JSONObject

/** Header/comment metadata is parsed via the shared Rust `aerobox-subscription` crate. */
internal object SubscriptionMetadataParser {
    data class SubscriptionUserInfo(
        val uploadBytes: Long? = null,
        val downloadBytes: Long? = null,
        val totalBytes: Long? = null,
        val expireTimestamp: Long? = null
    ) {
        fun remainingBytes(): Long? {
            val total = totalBytes ?: return null
            return (total - (uploadBytes ?: 0L)).coerceAtLeast(0L)
                .let { (it - (downloadBytes ?: 0L)).coerceAtLeast(0L) }
        }
    }

    data class ImportMetadata(
        val sanitizedContent: String,
        val profileTitle: String? = null,
        val canonicalUrl: String? = null,
        val updateIntervalMs: Long? = null,
        val userInfo: SubscriptionUserInfo? = null
    )

    fun parse(
        source: String,
        sourceUrl: String?,
        headers: Headers?
    ): ImportMetadata {
        val headersJson = headers?.let { raw ->
            JSONArray().apply {
                for (index in 0 until raw.size) {
                    put(JSONArray().put(raw.name(index)).put(raw.value(index)))
                }
            }.toString()
        }
        val result = RustCoreNative.parseSubscriptionMetadata(source, sourceUrl, headersJson)
        val userInfo = result.optJSONObject("user_info")?.let { info ->
            SubscriptionUserInfo(
                uploadBytes = optNonNegativeLong(info, "upload_bytes"),
                downloadBytes = optNonNegativeLong(info, "download_bytes"),
                totalBytes = optNonNegativeLong(info, "total_bytes"),
                expireTimestamp = optNonNegativeLong(info, "expire_timestamp_ms")
            )
        }
        return ImportMetadata(
            sanitizedContent = result.getString("sanitized_content"),
            profileTitle = optStringOrNull(result, "profile_title"),
            canonicalUrl = optStringOrNull(result, "canonical_url"),
            updateIntervalMs = optNonNegativeLong(result, "update_interval_ms"),
            userInfo = userInfo
        )
    }

    fun deriveSubscriptionName(url: String): String? =
        RustCoreNative.deriveSubscriptionName(url)

    fun isValidRemoteSubscriptionUrl(url: String): Boolean =
        RustCoreNative.isValidRemoteSubscriptionUrl(url)

    private fun optStringOrNull(obj: JSONObject, key: String): String? {
        if (!obj.has(key) || obj.isNull(key)) return null
        return obj.optString(key, "").takeIf { it.isNotEmpty() }
    }

    private fun optNonNegativeLong(obj: JSONObject, key: String): Long? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val number = obj.opt(key) as? Number ?: return null
        val value = number.toLong()
        return value.takeIf { it >= 0L }
    }
}
