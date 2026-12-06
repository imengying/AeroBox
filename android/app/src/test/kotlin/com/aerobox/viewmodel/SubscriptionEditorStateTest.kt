package com.aerobox.viewmodel

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SubscriptionEditorStateTest {
    private fun editor(local: Boolean = false) = SubscriptionEditorState(local,
        SubscriptionEditorInput("", "incorrect URL", true, "1440"))

    @Test fun failedSubscriptionStaysEditableAndCorrectedUrlCanBeAddedWithoutAName() = runTest {
        val editor = editor()
        var calls = 0
        assertTrue(editor.canSubmit)
        assertFalse(editor.submit { _, _, _, _ -> calls++; "订阅链接无效" })
        assertEquals("订阅链接无效", editor.error)
        assertEquals("incorrect URL", editor.input.url)
        assertFalse(editor.submitting)
        assertTrue(editor.canSubmit)

        editor.edit { it.copy(url = " https://example.test/subscription ") }
        assertNull(editor.error)
        assertTrue(editor.canSubmit)
        val finished = CompletableDeferred<String?>()
        val retry = async {
            editor.submit { name, url, autoUpdate, interval ->
                calls++
                assertEquals("", name)
                assertEquals("https://example.test/subscription", url)
                assertTrue(autoUpdate)
                assertEquals(86_400_000L, interval)
                finished.await()
            }
        }
        runCurrent()
        assertTrue(editor.submitting)
        assertFalse(editor.canSubmit)
        assertFalse(editor.submit { _, _, _, _ -> fail("Duplicate request"); null })
        editor.edit { it.copy(url = "must not overwrite pending input") }
        assertEquals(" https://example.test/subscription ", editor.input.url)
        finished.complete(null)
        assertTrue(retry.await())
        assertNull(editor.error)
        assertFalse(editor.submitting)
        assertEquals(2, calls)
    }

    @Test fun cancellingSubmissionReleasesTheButtonWithoutPublishingAnError() = runTest {
        val editor = editor()
        val waiting = async { editor.submit { _, _, _, _ -> CompletableDeferred<String?>().await() } }
        runCurrent()
        assertTrue(editor.submitting)
        waiting.cancelAndJoin()
        assertFalse(editor.submitting)
        assertNull(editor.error)
        assertTrue(editor.canSubmit)
        assertTrue(editor.submit { _, _, _, _ -> null })
    }

    @Test fun invalidIntervalsAndEmptyLocalNamesCannotReachTheRepository() = runTest {
        val remote = editor()
        for (minutes in listOf("", "14", Long.MAX_VALUE.toString())) {
            remote.edit { it.copy(intervalMinutes = minutes) }
            assertFalse(remote.canSubmit)
            assertFalse(remote.submit { _, _, _, _ -> fail("Invalid interval submitted"); null })
        }
        remote.edit { it.copy(autoUpdate = false) }
        assertTrue(remote.canSubmit)

        val local = editor(local = true)
        assertFalse(local.canSubmit)
        local.edit { it.copy(name = " 本地分组 ", url = "", intervalMinutes = "") }
        assertTrue(local.submit { name, url, autoUpdate, _ ->
            assertEquals("本地分组", name)
            assertEquals("", url)
            assertFalse(autoUpdate)
            null
        })
    }
}
