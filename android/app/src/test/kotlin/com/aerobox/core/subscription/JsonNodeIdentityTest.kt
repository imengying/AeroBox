package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import com.aerobox.core.`native`.RustCoreNative
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.connectionFingerprint
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class JsonNodeIdentityTest {
    private val node = ProxyNode(name = "香港 A", type = ProxyType.SHADOWSOCKS,
        server = "192.0.2.1", port = 443, password = "fixture-only", method = "aes-128-gcm")

    @Test fun everyFieldInTheRustNodeHasAnAndroidCounterpart() {
        // Rust serializes all FlatNode fields, including null options from other protocols.
        val flat = RustCoreNative.parseCanonicalOutbounds(nodeOutbound(node).toString())
            .getJSONArray("nodes").getJSONObject(0)
        val androidFields = ProxyNode::class.java.declaredFields.map { it.name }.toSet()
        val missing = flat.keys().asSequence().toSet() - androidFields
        assertTrue("Missing ProxyNode fields: $missing", missing.isEmpty())
    }

    @Test fun importingDistinctAliasesKeepsTheirNamesAndConnectionIdentities() {
        val original = listOf(node, node.copy(name = "香港 B"))
        val document = JSONArray(original.map(::nodeOutbound)).toString()
        val restored = JsonNodeParser.parseJsonContent(document).nodes
        assertEquals(original.map { it.name }, restored.map { it.name })
        // The import pipeline deduplicates on this fingerprint, including the name.
        assertEquals(2, restored.distinctBy { it.connectionFingerprint() }.size)
        assertEquals(original.map { it.connectionFingerprint() }, restored.map { it.connectionFingerprint() })
    }

    @Test fun defaultFirefoxAndExplicitDisableHaveDistinctStableConnectionIdentities() {
        val tcp = node.copy(type = ProxyType.TROJAN, method = null, tls = true, sni = node.server)
        val explicit = tcp.copy(fingerprint = "firefox")
        val disabled = tcp.copy(fingerprint = "")
        assertEquals(tcp.connectionFingerprint(), explicit.connectionFingerprint())
        assertNotEquals(tcp.connectionFingerprint(), disabled.connectionFingerprint())
        for (original in listOf(tcp, explicit, disabled)) {
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(original).toString()).nodes.single()
            assertEquals(original.connectionFingerprint(), restored.connectionFingerprint())
        }
    }

    @Test fun existingNameAndPsFieldsTakePrecedenceOverTag() {
        val outbound = nodeOutbound(node)
        outbound.put("name", "Explicit name").put("ps", "VMess name")
        assertEquals("Explicit name", JsonNodeParser.parseJsonContent(outbound.toString()).nodes.single().name)
        outbound.put("name", " ")
        assertEquals("VMess name", JsonNodeParser.parseJsonContent(outbound.toString()).nodes.single().name)
        outbound.put("ps", JSONObject.NULL)
        assertEquals(node.name, JsonNodeParser.parseJsonContent(outbound.toString()).nodes.single().name)
        outbound.remove("tag")
        assertEquals("SHADOWSOCKS", JsonNodeParser.parseJsonContent(outbound.toString()).nodes.single().name)
    }
}
