package com.aerobox.data.repository

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import java.io.ByteArrayOutputStream
import java.io.InputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

/** Reads both provider metadata and bounded UTF-8 content away from the UI thread. */
internal object LocalSubscriptionDocument {
    private const val MAX_BYTES = 8 * 1024 * 1024

    data class Content(val content: String, val nameHint: String)

    suspend fun read(context: Context, uri: Uri): Content = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val projection = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        var displayName = ""
        resolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameIndex >= 0) displayName = cursor.getString(nameIndex).orEmpty()
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex) && cursor.getLong(sizeIndex) > MAX_BYTES) {
                    throw LocalizedException.of(R.string.local_file_too_large)
                }
            }
        }
        currentCoroutineContext().ensureActive()
        val input = resolver.openInputStream(uri)
            ?: throw LocalizedException.of(R.string.cannot_read_local_file)
        val content = input.use { readText(it) }
        Content(content, displayName.substringBeforeLast('.'))
    }

    internal suspend fun readText(input: InputStream, maxBytes: Int = MAX_BYTES): String {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        while (true) {
            currentCoroutineContext().ensureActive()
            // Read at most one byte beyond the limit, regardless of provider metadata.
            val count = input.read(buffer, 0, minOf(buffer.size, maxBytes - output.size() + 1))
            if (count == -1) break
            if (count > maxBytes - output.size()) {
                throw LocalizedException.of(R.string.local_file_too_large)
            }
            output.write(buffer, 0, count)
        }
        return output.toString(Charsets.UTF_8.name()).removePrefix("\uFEFF").trim()
    }
}
