package com.aerobox.data.repository

import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import java.io.ByteArrayInputStream
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class LocalSubscriptionDocumentTest {
    @Test fun utf8ByteLimitIncludesBomAndWhitespaceAndStopsBeforeReadingTheWholeFile() = runTest {
        val content = "\uFEFF 订阅 🌙 \n".toByteArray(Charsets.UTF_8)
        assertEquals("订阅 🌙", LocalSubscriptionDocument.readText(content.inputStream(), content.size))
        val stream = ByteArrayInputStream(content + ByteArray(1024))
        try {
            LocalSubscriptionDocument.readText(stream, content.size - 1)
            fail("Expected the byte limit to reject the document")
        } catch (error: LocalizedException) {
            assertEquals(R.string.local_file_too_large, error.messageResId)
            assertEquals(1024, stream.available())
        }
    }

    @Test fun cancellationStopsReadingBeforeTheNextChunk() = runTest {
        var reads = 0
        var returned = false
        val task = launch {
            val caller = currentCoroutineContext().job
            val stream = object : ByteArrayInputStream(ByteArray(1024)) {
                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    reads++
                    val count = super.read(buffer, offset, minOf(1, length))
                    caller.cancel()
                    return count
                }
            }
            stream.use { LocalSubscriptionDocument.readText(it) }
            returned = true
        }
        task.join()
        assertTrue(task.isCancelled)
        assertEquals(1, reads)
        assertFalse(returned)
    }
}
