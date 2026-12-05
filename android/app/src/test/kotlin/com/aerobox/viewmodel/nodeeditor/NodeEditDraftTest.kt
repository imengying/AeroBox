package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.ConfigGenerator
import com.aerobox.core.subscription.JsonNodeParser
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NodeEditDraftTest {
    private val node = ProxyNode(id = 42, name = "Example", type = ProxyType.VLESS,
        server = "example.invalid", port = 443, uuid = "11111111-2222-3333-4444-555555555555")

    @Test fun browserDefaultAndExplicitDisableSurviveEditingAndExport() {
        val field = NodeEditFields.byKey.getValue("fingerprint")
        val draft = NodeEditDraft(node).change("tls", "true")
        assertEquals("firefox", draft.value(field))
        val disabled = draft.change("fingerprint", "")
        assertEquals("", disabled.node().fingerprint)
        val restored = JsonNodeParser.parseJsonContent(ConfigGenerator.exportNodes(listOf(disabled.node()))).nodes.single()
        assertEquals("", restored.fingerprint)
        assertEquals("", NodeEditDraft(restored).value(field))
        assertEquals("firefox", disabled.change("fingerprint", "firefox").node().fingerprint)
    }

    @Test fun renamingPreservesHiddenOptionsAndMetadata() {
        val original = node.copy(subscriptionId = 7, latency = 30, createdAt = 123,
            tls = true, tlsClientKey = "  private\nkey  ", tlsClientCertificate = "client certificate", echConfig = "imported ECH",
            muxEnabled = true, muxMaxStreams = 8, transportType = "ws", transportHeaders = "X-Test: value",
            wsMaxEarlyData = 1024, tcpKeepAlive = "30s", fallbackNetworkType = "cellular")
        val draft = NodeEditDraft(original).change("name", " Renamed ")
        assertEquals(original.copy(name = "Renamed"), draft.node())
        assertTrue(draft.errors().isEmpty())
        assertFalse(draft.change("name", original.name).changed)
    }

    @Test fun passwordWhitespaceAndMultilineCertificatesArePreserved() {
        val original = node.copy(type = ProxyType.TROJAN, password = "original",
            tlsCertificatePath = "/saved/root.pem", tlsClientCertificatePath = "/saved/client.pem",
            tlsClientKeyPath = "/saved/client.key")
        val draft = NodeEditDraft(original).change("password", "  new secret  ")
            .change("tlsClientCertificate", "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n")
            .change("tlsCertificate", "inline root").change("tlsClientKey", "  private\nkey  ")
        assertEquals("  new secret  ", draft.node().password)
        assertTrue(draft.node().tlsClientCertificate!!.endsWith("\n"))
        assertTrue(draft.errors().isEmpty())
        val tls = JSONObject(ConfigGenerator.exportNodes(listOf(draft.node())))
            .getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
        for (key in listOf("certificate", "client_certificate", "client_key")) {
            assertTrue(tls.has(key))
            assertFalse(tls.has("${key}_path"))
        }
        assertEquals("  private\nkey  ", tls.getString("client_key"))
        val restored = draft.change("tlsCertificate", "").change("tlsClientCertificate", "").change("tlsClientKey", "")
        val paths = JSONObject(ConfigGenerator.exportNodes(listOf(restored.node())))
            .getJSONArray("outbounds").getJSONObject(0).getJSONObject("tls")
        assertEquals("/saved/root.pem", paths.getString("certificate_path"))
        assertEquals("/saved/client.pem", paths.getString("client_certificate_path"))
        assertEquals("/saved/client.key", paths.getString("client_key_path"))
    }

    @Test fun invalidNumbersCannotSilentlyBecomeDefaults() {
        val original = node.copy(type = ProxyType.VMESS, alterId = 4)
        for (raw in listOf("", "0", "65536", "999999999999", "abc")) {
            assertTrue(raw, "port" in NodeEditDraft(original).change("port", raw).errors())
        }
        for (raw in listOf("-1", "999999999999", "1.5", "oops")) {
            assertEquals(R.string.node_edit_invalid_number, NodeEditDraft(original).change("alterId", raw).errors()["alterId"])
        }
        val valid = NodeEditDraft(original).change("port", " 80 ").change("alterId", " 0 ")
        assertTrue(valid.errors().isEmpty())
        assertEquals(80, valid.node().port)
        assertEquals(0, valid.node().alterId)
    }

    @Test fun headersSupportJsonAndLinesButRejectMalformedInput() {
        val original = node.copy(transportType = "ws")
        for (value in listOf("Host: example.invalid\nX-Token: value", "Host=example.invalid;X-Token=value",
            "{\"Host\":\"example.invalid\",\"X-Test\":[\"a\",\"b\"]}")) {
            assertTrue(value, NodeEditDraft(original).change("transportHeaders", value).errors().isEmpty())
        }
        for (value in listOf("broken header", "{not json}", "{\"Host\":false}", "{\"Host\":[1]}", "Bad Name: value", "   : value", "{\"Bad Name\":\"value\"}")) {
            assertEquals(value, R.string.node_edit_invalid_headers,
                NodeEditDraft(original).change("transportHeaders", value).errors()["transportHeaders"])
        }
    }

    @Test fun repeatedAndEmptyHeadersReachTheOutboundWithoutSplittingCookies() {
        val draft = NodeEditDraft(node.copy(transportType = "ws")).change("transportHeaders",
            "X-Test: one\nx-test: two\nX-Empty:\nCookie: session=one; theme=dark")
        assertTrue(draft.errors().isEmpty())
        val exported = ConfigGenerator.exportNodes(listOf(draft.node()))
        val headers = JSONObject(exported).getJSONArray("outbounds").getJSONObject(0)
            .getJSONObject("transport").getJSONObject("headers")
        assertEquals("[\"one\",\"two\"]", headers.getJSONArray("X-Test").toString())
        assertEquals("", headers.getString("X-Empty"))
        assertEquals("session=one; theme=dark", headers.getString("Cookie"))
        val restored = JsonNodeParser.parseJsonContent(exported).nodes.single()
        assertEquals(headers.getJSONArray("X-Test").toString(),
            JSONObject(restored.transportHeaders!!).getJSONArray("X-Test").toString())
        assertTrue(runCatching { ConfigGenerator.exportNodes(listOf(draft.node().copy(transportHeaders = "broken"))) }.isFailure)
    }

    @Test fun editingImportedHostUpdatesBothRepresentationsAndCanBeReverted() {
        for (type in listOf("vless", "http")) {
            val headerLocation = if (type == "vless") "\"transport\":{\"type\":\"ws\",\"headers\":{\"host\":[\"old.example\"],\"X-Test\":\"kept\"}}"
                else "\"headers\":{\"host\":[\"old.example\"],\"X-Test\":\"kept\"}"
            val original = JsonNodeParser.parseJsonContent("""{"type":"$type","server":"proxy.test",
                "server_port":443,"uuid":"fixture",$headerLocation}""").nodes.single()
            val draft = NodeEditDraft(original).change("transportHost", "new.example")
            assertEquals("new.example", draft.node().transportHost)
            val restored = JsonNodeParser.parseJsonContent(ConfigGenerator.exportNodes(listOf(draft.node()))).nodes.single()
            assertEquals("new.example", restored.transportHost)
            assertEquals("new.example", JSONObject(restored.transportHeaders!!).getString("host"))
            assertEquals("kept", JSONObject(restored.transportHeaders).getString("X-Test"))
            assertFalse(draft.change("transportHost", "old.example").changed)
            val editedHeaders = draft.change("transportHeaders", "Host: headers.example\nX-Test: kept")
            assertEquals("headers.example", editedHeaders.node().transportHost)
            assertNull(editedHeaders.change("transportHeaders", "X-Test: kept").node().transportHost)
        }
    }

    @Test fun validationMatchesProtocolSpecificUuidRules() {
        for (type in listOf(ProxyType.VMESS, ProxyType.VLESS)) {
            assertTrue(NodeEditDraft(node.copy(type = type)).change("uuid", "custom-user-id").errors().isEmpty())
        }
        val tuic = node.copy(type = ProxyType.TUIC, password = "fixture")
        assertEquals(R.string.node_edit_invalid_uuid, NodeEditDraft(tuic).change("uuid", "bad-id").errors()["uuid"])
        assertTrue(NodeEditDraft(tuic).change("uuid", "11111111222233334444555555555555").errors().isEmpty())
    }

    @Test fun realityValidatesKeyShortIdAndServerName() {
        val key = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 1 })
        val draft = NodeEditDraft(node.copy(server = "192.0.2.1"))
            .change("publicKey", key).change("shortId", "abc")
        assertEquals(R.string.error_reality_requires_sni, draft.errors()["sni"])
        assertEquals(R.string.node_edit_invalid_short_id, draft.errors()["shortId"])
        assertTrue(draft.change("shortId", "aabb").change("sni", "example.invalid").errors().isEmpty())
        assertEquals(R.string.node_edit_invalid_public_key, draft.change("publicKey", "bad-key").errors()["publicKey"])
    }

    @Test fun switchingTransportKeepsHiddenValuesAndValidationFollowsActiveTransport() {
        val draft = NodeEditDraft(node.copy(transportType = "ws", transportPath = "/ws", wsMaxEarlyData = 1024,
            tls = true, tcpFastOpen = true, tcpKeepAlive = "30s"))
            .change("transportHeaders", "invalid").change("transportType", "grpc")
        assertTrue(draft.errors().isEmpty())
        assertEquals("/ws", draft.node().transportPath)
        assertEquals(1024, draft.node().wsMaxEarlyData)
        assertTrue("transportHeaders" in draft.change("transportType", "ws").errors())
        val keys = NodeEditFields.all.filter { it.visible(draft.node()) }.map { it.key }
        assertTrue("transportServiceName" in keys)
        assertFalse("wsMaxEarlyData" in keys)
        val quic = draft.change("transportType", "quic")
        val quicOutbound = JSONObject(ConfigGenerator.exportNodes(listOf(quic.node())))
            .getJSONArray("outbounds").getJSONObject(0)
        assertFalse(quicOutbound.has("tcp_fast_open"))
        assertFalse(quicOutbound.has("tcp_keep_alive"))
        val grpc = JSONObject(ConfigGenerator.exportNodes(listOf(quic.change("transportType", "grpc").node())))
            .getJSONArray("outbounds").getJSONObject(0)
        assertTrue(grpc.getBoolean("tcp_fast_open"))
        assertEquals("30s", grpc.getString("tcp_keep_alive"))
        for ((options, isQuic) in listOf("mode=quic;tls;mode=websocket" to true,
            "mode=websocket;tls;mode=quic" to false, "m\\ode=quic;tls" to true)) {
            val plugin = node.copy(type = ProxyType.SHADOWSOCKS, method = "aes-128-gcm", password = "fixture",
                plugin = "v2ray-plugin", pluginOpts = options, tcpFastOpen = true)
            val outbound = JSONObject(ConfigGenerator.exportNodes(listOf(plugin)))
                .getJSONArray("outbounds").getJSONObject(0)
            assertEquals(options, !isQuic, outbound.has("tcp_fast_open"))
        }
    }

    @Test fun advancedFieldsReachTheGeneratedOutbound() {
        val draft = NodeEditDraft(node.copy(tls = true, transportType = "ws"))
            .change("muxEnabled", "true").change("muxMaxStreams", "8")
            .change("echEnabled", "true").change("echConfig", "fixture-ech")
            .change("wsMaxEarlyData", "1024").change("wsEarlyDataHeaderName", "Sec-WebSocket-Protocol")
        val outbound = JSONObject(ConfigGenerator.exportNodes(listOf(draft.node()))).getJSONArray("outbounds").getJSONObject(0)
        assertEquals(8, outbound.getJSONObject("multiplex").getInt("max_streams"))
        assertTrue(outbound.getJSONObject("tls").getJSONObject("ech").getBoolean("enabled"))
        assertEquals(1024, outbound.getJSONObject("transport").getInt("max_early_data"))

        val disabled = draft.change("muxEnabled", "false").change("echEnabled", "false")
        val disabledOutbound = JSONObject(ConfigGenerator.exportNodes(listOf(disabled.node())))
            .getJSONArray("outbounds").getJSONObject(0)
        for (settings in listOf(disabledOutbound.getJSONObject("multiplex"),
            disabledOutbound.getJSONObject("tls").getJSONObject("ech"))) {
            assertEquals(setOf("enabled"), settings.keys().asSequence().toSet())
            assertFalse(settings.getBoolean("enabled"))
        }
        assertEquals(8, disabled.node().muxMaxStreams)
        assertEquals("fixture-ech", disabled.node().echConfig)
        val restored = disabled.change("muxEnabled", "true").change("echEnabled", "true")
        assertEquals(outbound.toString(), JSONObject(ConfigGenerator.exportNodes(listOf(restored.node())))
            .getJSONArray("outbounds").getJSONObject(0).toString())
    }

    @Test fun naiveQuicCanBeChangedWithoutLosingOtherFields() {
        val original = node.copy(type = ProxyType.NAIVE, username = "u", password = "p", transportType = "quic",
            naiveProtocol = null, naiveExtraHeaders = "X-Test: yes", naiveQuicSessionReceiveWindow = "15MiB",
            udpOverTcpEnabled = false, udpOverTcpVersion = 0)
        assertEquals(original, NodeEditDraft(original).node())
        val draft = NodeEditDraft(original).change("naiveProtocol", "https")
        assertNull(draft.node().transportType)
        assertEquals("https", draft.node().naiveProtocol)
        assertEquals(original.naiveExtraHeaders, draft.node().naiveExtraHeaders)
        assertEquals("15MiB", draft.node().naiveQuicSessionReceiveWindow)
        val outbound = JSONObject(ConfigGenerator.exportNodes(listOf(draft.node())))
            .getJSONArray("outbounds").getJSONObject(0)
        assertFalse(outbound.has("quic_session_receive_window"))
        assertFalse(outbound.getBoolean("udp_over_tcp"))
        assertEquals(0, draft.node().udpOverTcpVersion)
        val quic = JSONObject(ConfigGenerator.exportNodes(listOf(draft.change("naiveProtocol", "quic").node())))
            .getJSONArray("outbounds").getJSONObject(0)
        assertEquals("15MiB", quic.getString("quic_session_receive_window"))
    }

    @Test fun protocolsDoNotExposeUnsupportedOrConflictingOptions() {
        fun keys(n: ProxyNode) = NodeEditFields.all.filter { it.visible(n) }.map { it.key }
        assertFalse("tcpFastOpen" in keys(node.copy(type = ProxyType.ANYTLS)))
        assertFalse("fingerprint" in keys(node.copy(type = ProxyType.NAIVE)))
        assertTrue("allowInsecure" in keys(node.copy(type = ProxyType.NAIVE)))
        assertTrue("tlsCertificatePublicKeySha256" in keys(node.copy(type = ProxyType.NAIVE)))
        assertTrue("tlsCertificateSha256" in keys(node.copy(type = ProxyType.NAIVE)))
        assertFalse("tlsClientKey" in keys(node.copy(type = ProxyType.NAIVE)))
        assertTrue("tlsCertificate" in keys(node.copy(type = ProxyType.NAIVE)))
        // Keep the switch reachable so a conflicting imported configuration can be corrected.
        assertTrue("muxEnabled" in keys(node.copy(type = ProxyType.SHADOWSOCKS, udpOverTcpEnabled = true)))
        assertFalse("sni" in keys(node.copy(type = ProxyType.HTTP, tls = false)))
        assertTrue("publicKey" in keys(node.copy(tls = false)))
    }

    @Test fun hysteriaPortRangesAreCheckedBeforeSaving() {
        val original = node.copy(type = ProxyType.HYSTERIA2, password = "fixture", hopInterval = "10s")
        val hopping = NodeEditDraft(original).change("serverPorts", "443, 1000 - 2000, 3000:4000")
        assertTrue(hopping.errors().isEmpty())
        assertEquals("10s", JSONObject(ConfigGenerator.exportNodes(listOf(hopping.node())))
            .getJSONArray("outbounds").getJSONObject(0).getString("hop_interval"))
        val fixed = hopping.change("serverPorts", "")
        assertEquals("10s", fixed.node().hopInterval)
        assertEquals(R.string.node_edit_hopping_requires_ports, fixed.errors()["hopInterval"])
        assertTrue(NodeEditFields.byKey.getValue("hopInterval").visible(fixed.node()))
        assertEquals("10s", JSONObject(ConfigGenerator.exportNodes(listOf(fixed.node())))
            .getJSONArray("outbounds").getJSONObject(0).getString("hop_interval"))
        val corrected = fixed.change("hopInterval", "")
        assertTrue(corrected.errors().isEmpty())
        assertFalse(JSONObject(ConfigGenerator.exportNodes(listOf(corrected.node())))
            .getJSONArray("outbounds").getJSONObject(0).has("hop_interval"))
        assertTrue(fixed.change("hopInterval", "0s").errors().isEmpty())
        val restored = fixed.change("serverPorts", "443,8443")
        assertTrue(restored.errors().isEmpty())
        assertEquals("10s", restored.node().hopInterval)
        for (raw in listOf("0", "80,", "2000:1000", "65536", "100-200-300")) {
            assertEquals(raw, R.string.node_edit_invalid_ports, NodeEditDraft(original).change("serverPorts", raw).errors()["serverPorts"])
        }
    }
}
