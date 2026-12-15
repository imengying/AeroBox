package com.aerobox.data.repository

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BackupCodecTest {
    @Test fun restoreCountsUseOriginalIdsAndExcludeUngroupedNodes() {
        val nodes = JSONArray()
        for (id in listOf(0L, 42L, 7L, 42L, 0L, Long.MAX_VALUE)) {
            nodes.put(JSONObject().put("subscriptionId", id))
        }
        assertEquals(mapOf(42L to 2, 7L to 1, Long.MAX_VALUE to 1), restoredNodeCounts(nodes))
        assertTrue(restoredNodeCounts(JSONArray()).isEmpty())
        assertEquals(42L, nodes.getJSONObject(1).getLong("subscriptionId"))
    }

    private val settings = JSONObject().put("theme", "深色 🌙")
    private val group = JSONObject().put("id", 7L).put("name", "订阅")
    private val node = JSONObject().put("id", 42L).put("password", "fixture-only").put("optional", JSONObject.NULL)
        .put("anytlsClientMetadata", "  client=测试  ").put("anytlsDisableReuse", 0)
        .put("httpVersion", 0).put("httpDisableVersionFallback", 1)
        .put("httpIdleTimeout", "250us").put("httpPingTimeout", "0s")
        .put("tlsHandshakeTimeout", "1.5s").put("tlsCertificateChainSha256", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
        .put("hysteria2DisableLossCompensation", 0).put("hopIntervalMax", "30s")
        .put("vlessEncryption", "mlkem768x25519plus.native.0rtt.AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
        .put("fingerprint", "").put("obfsMinPacketSize", 0).put("obfsMaxPacketSize", 2048).put("tlsKernelTx", 1).put("tlsKernelRx", 0)

    private fun encode(codec: BackupCodec, groups: Int = 1, nodes: Int = 1): ByteArray =
        codec.encode(1, "test", settings, (1..groups).asSequence().map { group }, (1..nodes).asSequence().map { node })

    @Test fun roundTripPreservesEnvelopeSettingsAndRows() {
        val codec = BackupCodec()
        val restored = codec.read(encode(codec).inputStream())
        assertEquals("aerobox-backup", restored.getString("format"))
        assertEquals(1, restored.getInt("version"))
        assertEquals(1, restored.getInt("schema"))
        assertEquals("test", restored.getString("appVersion"))
        assertEquals("深色 🌙", restored.getJSONObject("settings").getString("theme"))
        assertEquals(7L, restored.getJSONArray("subscriptions").getJSONObject(0).getLong("id"))
        val restoredNode = restored.getJSONArray("proxy_nodes").getJSONObject(0)
        assertEquals("fixture-only", restoredNode.getString("password"))
        assertTrue(restoredNode.isNull("optional"))
        assertEquals(node.keys().asSequence().toSet(), restoredNode.keys().asSequence().toSet())
        node.keys().forEach { key ->
            val expected = node.get(key)
            if (expected is Number) assertEquals(key, expected.toLong(), restoredNode.getLong(key))
            else assertEquals(key, expected, restoredNode.get(key))
        }
    }

    @Test fun byteLimitIsIdenticalForExportAndRestoreIncludingMultibyteText() {
        val bytes = encode(BackupCodec())
        assertTrue(bytes.size > bytes.toString(Charsets.UTF_8).length)
        val exact = BackupCodec(BackupLimits(maxBytes = bytes.size))
        assertArrayEquals(bytes, encode(exact))
        assertEquals(1, exact.read(bytes.inputStream()).getJSONArray("proxy_nodes").length())
        val tooSmall = BackupCodec(BackupLimits(maxBytes = bytes.size - 1))
        assertThrows(BackupLimitExceededException::class.java) { encode(tooSmall) }
        assertThrows(BackupLimitExceededException::class.java) { tooSmall.read(bytes.inputStream()) }
    }

    @Test fun rowLimitsAreIdenticalForExportAndRestore() {
        val codec = BackupCodec(BackupLimits(maxSubscriptions = 2, maxNodes = 3))
        val accepted = codec.read(encode(codec, groups = 2, nodes = 3).inputStream())
        assertEquals(2, accepted.getJSONArray("subscriptions").length())
        assertEquals(3, accepted.getJSONArray("proxy_nodes").length())
        for ((groups, nodes) in listOf(3 to 3, 2 to 4)) {
            assertThrows(BackupLimitExceededException::class.java) { encode(codec, groups, nodes) }
            val oversized = encode(BackupCodec(), groups, nodes)
            assertThrows(BackupLimitExceededException::class.java) { codec.read(oversized.inputStream()) }
        }
    }

    @Test fun exportStopsReadingRowsWhenSizeLimitIsReached() {
        var rowsRead = 0
        val rows = generateSequence {
            rowsRead++
            JSONObject().put("data", "x".repeat(1024))
        }
        assertThrows(BackupLimitExceededException::class.java) {
            BackupCodec(BackupLimits(maxBytes = 1024)).encode(2, "test", settings, emptySequence(), rows)
        }
        assertTrue("The entire table must not be materialized", rowsRead < 50)
    }
}
