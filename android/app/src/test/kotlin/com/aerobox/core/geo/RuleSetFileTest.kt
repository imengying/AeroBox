package com.aerobox.core.geo

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.concurrent.TimeUnit
import java.util.zip.DeflaterOutputStream
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZInputStream
import org.tukaani.xz.XZOutputStream

/** File installation calls the same native parser as JNI, through the host checker. */
class RuleSetFileTest {
    @get:Rule val temporary = TemporaryFolder()
    private lateinit var checker: String
    private lateinit var original: ByteArray
    private lateinit var replacement: ByteArray

    @Before fun nativeParser() {
        val executable = System.getProperty("aerobox.nativeConfigChecker")
        assumeTrue("Run scripts/ci/run-regression-tests.sh for native SRS validation", !executable.isNullOrBlank())
        checker = executable!!
        require(File(checker).canExecute())
        original = File(requireNotNull(System.getProperty("aerobox.ruleSetFixtures")), "singbox-v2.srs").readBytes()
        // The upstream fixture's supported predicates also have the same v3 encoding.
        replacement = original.copyOf().apply { this[3] = 3 }
    }

    @Test fun downloadedAndCompressedRulesReplaceTheWholeFile() {
        val file = existingRuleSet()
        file.writeRuleSet(replacement.inputStream(), ::validate)
        assertArrayEquals(replacement, file.readBytes())
        assertTrue(file.isValidRuleSet(::validate))

        XZInputStream(compress(original).inputStream()).use { file.writeRuleSet(it, ::validate) }
        assertArrayEquals(original, file.readBytes())
        assertNoTemporaryFile(file)
    }

    @Test fun completeNativeValidationPreservesExistingRulesOnCorruptOrUnsupportedData() {
        val file = existingRuleSet()
        for (invalid in invalidRules()) {
            val error = assertThrows(IOException::class.java) { file.writeRuleSet(invalid.inputStream(), ::validate) }
            assertFalse(error.message.isNullOrBlank())
            assertArrayEquals(original, file.readBytes())
            assertNoTemporaryFile(file)
        }
    }

    @Test fun interruptedDownloadPreservesExistingRulesAndRemovesPartialFile() {
        val file = existingRuleSet()
        val input = object : ByteArrayInputStream(replacement + ByteArray(16_384)) {
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                if (available() == 0) throw IOException("Connection interrupted")
                return super.read(buffer, offset, length)
            }
        }
        assertThrows(IOException::class.java) { file.writeRuleSet(input, ::validate) }
        assertArrayEquals(original, file.readBytes())
        assertNoTemporaryFile(file)

        val oversized = object : InputStream() {
            private var remaining = 64L * 1024 * 1024 + 1
            override fun read(): Int = if (remaining-- > 0) 0 else -1
            override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                if (remaining == 0L) return -1
                val count = minOf(remaining, length.toLong()).toInt()
                buffer.fill(0, offset, offset + count)
                remaining -= count
                return count
            }
        }
        assertThrows(IOException::class.java) {
            file.writeRuleSet(oversized) { error("Oversized input reached the parser") }
        }
        assertArrayEquals(original, file.readBytes())
        assertNoTemporaryFile(file)
    }

    @Test fun truncatedCompressedAssetPreservesExistingRules() {
        val file = existingRuleSet()
        val compressed = compress(replacement)
        assertThrows(IOException::class.java) {
            XZInputStream(compressed.copyOf(compressed.size - 8).inputStream()).use {
                file.writeRuleSet(it, ::validate)
            }
        }
        assertArrayEquals(original, file.readBytes())
        assertNoTemporaryFile(file)
    }

    @Test fun failedReplacementDoesNotDeleteTheDestination() {
        val directory = temporary.newFolder("rules.srs")
        val existing = File(directory, "keep").apply { writeBytes(original) }
        assertThrows(IOException::class.java) { directory.writeRuleSet(replacement.inputStream(), ::validate) }
        assertArrayEquals(original, existing.readBytes())
        assertNoTemporaryFile(directory)
    }

    @Test fun missingOrCorruptCachesAreUnavailableEvenWithValidMagic() {
        val file = File(temporary.root, "rules.srs")
        assertFalse(file.isValidRuleSet(::validate))
        for (invalid in invalidRules()) {
            file.writeBytes(invalid)
            assertFalse(file.isValidRuleSet(::validate))
        }
        assertFalse(temporary.root.isValidRuleSet(::validate))
    }

    @Test fun invalidNewerCacheFallsBackToBundledRulesAndUpdatesVersionOnlyAfterValidation() {
        val file = existingRuleSet().apply { writeBytes(original.copyOf(8)) }
        val version = temporary.newFile("version").apply { writeText("999") }
        file.ensureBundledRuleSet(version, "100", { replacement.inputStream() }, ::validate)
        assertArrayEquals(replacement, file.readBytes())
        assertEquals("100", version.readText())
        assertNoTemporaryFile(file)
        assertNoTemporaryFile(version)

        // A later attempt validates the cache but does not open an older bundle.
        file.ensureBundledRuleSet(version, "99", { error("valid newer cache was replaced") }, ::validate)
        assertArrayEquals(replacement, file.readBytes())
    }

    @Test fun malformedBundledUpdateLeavesBothRulesAndVersionIntact() {
        val file = existingRuleSet()
        val version = temporary.newFile("version").apply { writeText("100") }
        var checkedTemporary = false
        assertThrows(IOException::class.java) {
            file.ensureBundledRuleSet(version, "200", { replacement.copyOf(8).inputStream() }) { candidate ->
                if (candidate != file) {
                    assertEquals("${file.name}.tmp", candidate.name)
                    assertArrayEquals(original, file.readBytes())
                    assertEquals("100", version.readText())
                    checkedTemporary = true
                }
                validate(candidate)
            }
        }
        assertTrue(checkedTemporary)
        assertArrayEquals(original, file.readBytes())
        assertEquals("100", version.readText())
        assertNoTemporaryFile(file)
        assertNoTemporaryFile(version)
    }

    private fun validate(file: File) {
        val process = ProcessBuilder(checker, "--check-rules", file.absolutePath).redirectErrorStream(true).start()
        try {
            process.outputStream.close()
            if (!process.waitFor(15, TimeUnit.SECONDS)) throw IOException("Native rule validation timed out")
            val output = process.inputStream.bufferedReader().use { it.readText() }
            if (process.exitValue() != 0) throw IOException(output.trim())
        } finally {
            if (process.isAlive) process.destroyForcibly().waitFor()
        }
    }

    private fun invalidRules() = listOf(
        byteArrayOf(), "SRS".toByteArray(), "<html>error</html>".toByteArray(),
        "SRS\u0002not a compressed rule set".toByteArray(),
        original.copyOf(original.size - 1),
        original.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() },
        original.copyOf().apply { this[3] = 6 },
        original + byteArrayOf(0),
        // Valid SRS structure and zlib checksum, but the regex cannot compile.
        srs(byteArrayOf(1, 0, 4, 1, 1, '['.code.toByte(), -1, 0))
    )

    private fun srs(payload: ByteArray): ByteArray {
        val output = ByteArrayOutputStream()
        output.write(byteArrayOf(83, 82, 83, 2))
        DeflaterOutputStream(output).use { it.write(payload) }
        return output.toByteArray()
    }

    private fun existingRuleSet() = temporary.newFile("rules.srs").apply { writeBytes(original) }

    private fun compress(contents: ByteArray): ByteArray {
        val output = ByteArrayOutputStream()
        XZOutputStream(output, LZMA2Options()).use { it.write(contents) }
        return output.toByteArray()
    }

    private fun assertNoTemporaryFile(file: File) {
        assertFalse(File(file.parentFile, "${file.name}.tmp").exists())
    }
}
