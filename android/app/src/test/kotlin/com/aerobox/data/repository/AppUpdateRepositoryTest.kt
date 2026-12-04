package com.aerobox.data.repository

import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AppUpdateRepositoryTest {
    @Test fun selectsHighestAndroidVersionAmongMixedPlatformsAndReleaseStates() {
        val repository = repository {
            page(
                release("linux-v99.0.0"),
                release("v99.0.0"),
                release("android-beta"),
                release("android-v20.0.0", draft = true),
                release("android-v30.0.0", prerelease = true),
                release("android-v1.9.0"),
                release("android-v1.10.0"),
                release("android-v1.8.9")
            )
        }

        val result = repository.checkLatestRelease("1.9.2")

        assertEquals("1.9.2", result.currentVersion)
        assertEquals("1.10.0", result.latestVersion)
        assertEquals("$RELEASES_WEB/tag/android-v1.10.0", result.releaseUrl)
        assertTrue(result.isUpdateAvailable)
    }

    @Test fun traversesLinuxPagesAndFindsTheHighestVersionOnALaterPage() {
        val requestedPages = mutableListOf<String?>()
        val repository = repository { request ->
            val number = request.url.queryParameter("page")
            requestedPages += number
            when (number) {
                "1" -> page(
                    *Array(100) { release("linux-v10.0.$it") },
                    link = "<$RELEASES_API?per_page=100&page=3>; rel=\"last\", " +
                        "<$RELEASES_API?per_page=100&page=2>; rel=\"next\""
                )
                "2" -> page(
                    release("android-v2.9.0"),
                    link = "<$RELEASES_API?per_page=100&page=1>; rel=\"prev\", " +
                        "<$RELEASES_API?per_page=100&page=3>; rel=\"next\""
                )
                "3" -> page(
                    release("android-v2.10.0"), release("android-v1.99.0"),
                    link = "<$RELEASES_API?per_page=100&page=2>; rel=\"prev\""
                )
                else -> error("Unexpected page: $number")
            }
        }

        val result = repository.checkLatestRelease("2.9.1")

        assertEquals(listOf("1", "2", "3"), requestedPages)
        assertEquals("2.10.0", result.latestVersion)
        assertTrue(result.isUpdateAvailable)
    }

    @Test fun rejectsLegacyAndMalformedReleaseTagsWithoutHidingValidAndroidReleases() {
        val repository = repository {
            page(
                release("1.99.0"), release("v2.0.0"), release("V3.0.0"),
                release("Android-v4.0.0"), release("android-vv5.0.0"),
                release("android-v"), release("android-v-1.0"),
                release("android-v1..6"), release("android-v1.6.x"),
                release("android-v2147483648.0"), release("android-v1.6.0")
            )
        }

        assertEquals("1.6.0", repository.checkLatestRelease("1.5.0").latestVersion)
    }

    @Test fun equalVersionsAndCurrentBuildSuffixesDoNotOfferAnUpdate() {
        val repository = repository { page(release("android-v1.0.0")) }

        for (current in listOf("1", "1.0", "1.0.0", "1.0.0-beta.12", "1.0.0+build.12")) {
            val result = repository.checkLatestRelease(current)
            assertEquals(current, result.currentVersion)
            assertFalse(current, result.isUpdateAvailable)
        }
    }

    @Test fun newerInstalledVersionDoesNotOfferADowngrade() {
        val repository = repository { page(release("android-v1.10.9")) }

        assertFalse(repository.checkLatestRelease("2.0.0").isUpdateAvailable)
    }

    @Test fun missingReleaseUrlFallsBackToTheSelectedAndroidTag() {
        val repository = repository {
            page(release("android-v1.2.3").apply { remove("html_url") })
        }

        assertEquals(
            "$RELEASES_WEB/tag/android-v1.2.3",
            repository.checkLatestRelease("1.0.0").releaseUrl
        )
    }

    @Test fun noStableAndroidReleaseReportsFailureForEmptyOrUnmatchedLists() {
        val responses = listOf(
            page(),
            page(
                release("linux-v5.0.0"), release("v6.0.0"), release("android-beta"),
                release("android-v7.0.0", draft = true),
                release("android-v8.0.0", prerelease = true), release("android-vinvalid")
            )
        )

        for (response in responses) {
            val repository = repository { response }
            val error = assertThrows(IllegalStateException::class.java) {
                repository.checkLatestRelease("1.0.0")
            }
            assertEquals("No stable Android release found", error.message)
        }
    }

    @Test fun aLaterHttpFailureDoesNotReturnAPartialReleaseResult() {
        val repository = repository { request ->
            when (request.url.queryParameter("page")) {
                "1" -> page(
                    release("android-v2.0.0"),
                    link = "<$RELEASES_API?per_page=100&page=2>; rel=\"next\""
                )
                "2" -> Page("rate limited", status = 403)
                else -> error("Unexpected page")
            }
        }

        val error = assertThrows(IllegalStateException::class.java) {
            repository.checkLatestRelease("1.0.0")
        }
        assertEquals("GitHub releases API returned HTTP 403", error.message)
    }

    @Test fun repeatedPaginationLinkReportsFailureInsteadOfLooping() {
        var requests = 0
        val repository = repository {
            requests++
            page(
                release("linux-v1.0.0"),
                link = "<$RELEASES_API?per_page=100&page=1>; rel=\"next\""
            )
        }

        val error = assertThrows(IllegalStateException::class.java) {
            repository.checkLatestRelease("1.0.0")
        }
        assertEquals("GitHub releases pagination did not advance", error.message)
        assertEquals(1, requests)
    }

    private fun repository(respond: (Request) -> Page): AppUpdateRepository {
        val client = OkHttpClient.Builder().addInterceptor { chain ->
            val request = chain.request()
            assertEquals("https", request.url.scheme)
            assertEquals("api.github.com", request.url.host)
            assertEquals("/repos/imengying/AeroBox/releases", request.url.encodedPath)
            assertEquals("100", request.url.queryParameter("per_page"))
            assertEquals("application/vnd.github+json", request.header("Accept"))
            assertEquals("AeroBox-Android", request.header("User-Agent"))
            val page = respond(request)
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1)
                .code(page.status).message("fixture").body(page.body.toResponseBody())
                .apply { page.link?.let { header("Link", it) } }
                .build()
        }.build()
        return AppUpdateRepository(client)
    }

    private fun release(tag: String, draft: Boolean = false, prerelease: Boolean = false) =
        JSONObject().put("tag_name", tag).put("draft", draft).put("prerelease", prerelease)
            .put("html_url", "$RELEASES_WEB/tag/$tag")

    private fun page(vararg releases: JSONObject, link: String? = null) =
        Page(JSONArray(releases.toList()).toString(), link = link)

    private data class Page(val body: String, val status: Int = 200, val link: String? = null)

    companion object {
        private const val RELEASES_API = "https://api.github.com/repos/imengying/AeroBox/releases"
        private const val RELEASES_WEB = "https://github.com/imengying/AeroBox/releases"
    }
}
