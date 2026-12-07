package com.aerobox.data.repository

import com.aerobox.core.network.SharedHttpClient
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray

class AppUpdateRepository(
    private val client: OkHttpClient = SharedHttpClient.base
) {
    fun checkLatestRelease(currentVersion: String): AppUpdateInfo {
        val currentParts = parseVersion(currentVersion)
            ?: error("Unsupported app version: $currentVersion")
        var nextPage: HttpUrl? = RELEASES_API_URL.toHttpUrl().newBuilder()
            .addQueryParameter("per_page", "100")
            .addQueryParameter("page", "1")
            .build()
        val visitedPages = mutableSetOf<HttpUrl>()
        var latest: StableRelease? = null

        while (true) {
            val pageUrl = nextPage ?: break
            check(visitedPages.size < MAX_PAGES) { "GitHub releases pagination limit exceeded" }
            check(pageUrl.isHttps && pageUrl.host.equals("api.github.com", ignoreCase = true)) {
                "Unexpected GitHub releases pagination host: ${pageUrl.host}"
            }
            check(visitedPages.add(pageUrl)) { "GitHub releases pagination did not advance" }
            val request = Request.Builder()
                .url(pageUrl)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "AeroBox-Android")
                .build()

            client.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    error("GitHub releases API returned HTTP ${response.code}")
                }
                val bodyText = readBoundedUtf8(response.body.byteStream(), MAX_RESPONSE_BYTES)
                val releases = JSONArray(bodyText)
                for (index in 0 until releases.length()) {
                    val release = releases.optJSONObject(index) ?: continue
                    if (release.optBoolean("draft", true) || release.optBoolean("prerelease", true)) continue
                    val tag = release.optString("tag_name").trim()
                    if (!tag.startsWith(RELEASE_TAG_PREFIX)) continue
                    val version = tag.removePrefix(RELEASE_TAG_PREFIX)
                    val parts = parseVersion(version) ?: continue
                    val previous = latest
                    if (previous == null || compareVersions(parts, previous.parts) > 0) {
                        val rawUrl = release.optString("html_url").trim()
                        val safeUrl = rawUrl.takeIf { it.startsWith("$RELEASES_WEB_URL/") }
                            ?: "$RELEASES_WEB_URL/tag/$tag"
                        latest = StableRelease(
                            version = version,
                            parts = parts,
                            url = safeUrl
                        )
                    }
                }
                // Prereleases and maintenance releases can occupy any page.
                nextPage = response.headers("Link").firstNotNullOfOrNull { header ->
                    NEXT_PAGE_LINK.find(header)?.groupValues?.get(1)
                }?.toHttpUrl()
            }
        }

        val release = latest ?: error("No stable AeroBox release found")
        return AppUpdateInfo(
            currentVersion = currentVersion,
            latestVersion = release.version,
            releaseUrl = release.url,
            isUpdateAvailable = compareVersions(currentParts, release.parts) < 0
        )
    }

    private fun compareVersions(current: List<Int>, latest: List<Int>): Int {
        val maxSize = maxOf(current.size, latest.size, 3)
        for (index in 0 until maxSize) {
            val currentPart = current.getOrNull(index) ?: 0
            val latestPart = latest.getOrNull(index) ?: 0
            if (currentPart != latestPart) return currentPart.compareTo(latestPart)
        }
        return 0
    }

    private fun parseVersion(raw: String): List<Int>? {
        val version = raw.trim()
        if (!VERSION_PATTERN.matches(version)) return null
        val normalized = version
            .substringBefore('+')
            .substringBefore('-')
        val parts = normalized.split('.')
        return parts.map { part ->
            part.toIntOrNull() ?: return null
        }
    }

    private fun readBoundedUtf8(stream: java.io.InputStream, maxBytes: Int): String {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            check(total <= maxBytes) { "GitHub releases response exceeded $maxBytes bytes" }
            output.write(buffer, 0, read)
        }
        return output.toString(Charsets.UTF_8.name())
    }

    private data class StableRelease(val version: String, val parts: List<Int>, val url: String)

    companion object {
        private const val MAX_PAGES = 20
        private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
        private const val REPOSITORY = "imengying/AeroBox"
        private const val RELEASE_TAG_PREFIX = "v"
        private const val RELEASES_API_URL = "https://api.github.com/repos/$REPOSITORY/releases"
        private const val RELEASES_WEB_URL = "https://github.com/$REPOSITORY/releases"
        private val VERSION_PATTERN = Regex("[0-9]+(?:\\.[0-9]+){2}(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?")
        private val NEXT_PAGE_LINK = Regex("<([^>]+)>\\s*;\\s*rel=\"next\"")
    }
}

data class AppUpdateInfo(
    val currentVersion: String,
    val latestVersion: String,
    val releaseUrl: String,
    val isUpdateAvailable: Boolean
)
