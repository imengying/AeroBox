package com.aerobox.core.config

import com.aerobox.core.`native`.RustCoreNative
import org.json.JSONObject

/** Thin Android wrapper delegating XHTTP extra option canonicalization to `aerobox-config`. */
internal object XhttpOptions {
    /** Strictly parses editor/stored XHTTP extra JSON; rejects unknown or duplicate keys. */
    fun parseExtra(raw: String?): JSONObject? {
        val text = raw?.trim()?.takeIf(String::isNotEmpty) ?: return null
        val canonical = try {
            RustCoreNative.parseXhttpExtra(text, strict = true)
        } catch (error: IllegalStateException) {
            throw IllegalArgumentException(error.message ?: "Invalid XHTTP extra", error)
        } ?: return null
        return JSONObject(canonical)
    }
}
