package com.aerobox.core.geo

import com.aerobox.core.`native`.RustCoreNative
import com.aerobox.utils.writeAtomically
import java.io.File
import java.io.IOException
import java.io.InputStream

private const val MAX_RULE_SET_BYTES = 64L * 1024 * 1024

private fun validateRuleSet(file: File) {
    try {
        RustCoreNative.validateRuleSetFile(file)
    } catch (error: Exception) {
        throw IOException("Invalid rule set: ${error.message}", error)
    }
}

/** Full runtime validation belongs on IO, never in a composable's file-status lookup. */
internal fun File.isValidRuleSet(validate: (File) -> Unit = ::validateRuleSet): Boolean {
    if (!isFile || length() !in 4..MAX_RULE_SET_BYTES) return false
    return try {
        validate(this)
        true
    } catch (_: Exception) {
        false
    }
}

/** The caller owns [input] and serializes writes. Validate the closed temp file before replacing. */
internal fun File.writeRuleSet(input: InputStream, validate: (File) -> Unit = ::validateRuleSet) {
    writeAtomically(validate = validate) { output ->
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        var size = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            size += count
            if (size > MAX_RULE_SET_BYTES) throw IOException("Rule set exceeds 64 MiB")
            output.write(buffer, 0, count)
        }
    }
}

/** Invalid caches are replaced even when their version claims to be newer. */
internal fun File.ensureBundledRuleSet(
    versionFile: File,
    assetVersion: String,
    openAsset: () -> InputStream,
    validate: (File) -> Unit = ::validateRuleSet
) {
    val localVersion = runCatching { versionFile.readText().trim() }.getOrDefault("")
    if (isValidRuleSet(validate) && localVersion.isNotBlank() &&
        !shouldReplaceByVersion(assetVersion, localVersion)) return
    openAsset().use { writeRuleSet(it, validate) }
    versionFile.writeRuleSetVersion(assetVersion)
}

internal fun File.writeRuleSetVersion(version: String) {
    runCatching { writeAtomically { it.write(version.trim().toByteArray()) } }
}

private fun shouldReplaceByVersion(assetVersion: String, localVersion: String): Boolean {
    if (assetVersion == localVersion) return false
    val assetNum = assetVersion.toLongOrNull()
    val localNum = localVersion.toLongOrNull()
    return assetNum == null || localNum == null || assetNum > localNum
}
