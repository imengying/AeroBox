package com.aerobox.viewmodel

import java.io.File

/** Opaque tokens and expiry for private editor drafts. */
internal object DraftFileTokens {
    private const val MAX_AGE_MILLIS = 7 * 24 * 60 * 60 * 1000L
    private val TOKEN = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

    fun isValidToken(value: String): Boolean = TOKEN.matches(value)

    fun removeExpired(directory: File, retainedToken: String?) {
        val expiry = System.currentTimeMillis() - MAX_AGE_MILLIS
        directory.listFiles().orEmpty().filter {
            val token = it.name.removeSuffix(".tmp")
            token != retainedToken && isValidToken(token) && it.lastModified() < expiry
        }.forEach { it.delete() }
    }
}
