package com.aerobox.core.`native`

import org.json.JSONObject
import java.io.File

/** Shared by JNI calls and the host configuration contract, without loading JNI. */
internal fun prepareRustConfig(configJson: String, storageDirectory: () -> String): String {
    val config = JSONObject(configJson)
    val cache = config.optJSONObject("experimental")?.optJSONObject("cache_file")
    if (cache != null && cache.optBoolean("enabled") && !cache.has("path")) {
        val directory = storageDirectory()
        check(directory.isNotBlank()) { "A private storage directory is required for persistent DNS and rules" }
        val file = File(directory)
        check(file.isDirectory || file.mkdirs()) { "Cannot create core storage directory" }
        // Android's app mount namespace may expose /data/user/0 as an alias.
        // Resolve the default private directory before Rust's no-follow
        // traversal. Explicit cache paths never enter this branch.
        val canonicalDirectory = file.canonicalFile
        cache.put("path", File(canonicalDirectory, "cache").absolutePath)
    }
    return config.toString()
}
