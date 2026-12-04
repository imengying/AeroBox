package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.ConfigGenerator
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NodeEditValidationTest {
    private val node = ProxyNode(name = "Example", type = ProxyType.VLESS,
        server = "example.invalid", port = 443, uuid = "11111111-2222-3333-4444-555555555555")
    private val realityKey = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 1 })
    private val spki = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val certificate = "12".repeat(32)

    private fun keys(node: ProxyNode) = NodeEditFields.all.filter { it.visible(node) }.map { it.key }.toSet()
    private fun outbound(draft: NodeEditDraft) = JSONObject(ConfigGenerator.exportNodes(listOf(draft.node())))
        .getJSONArray("outbounds").getJSONObject(0)
    private fun assertValid(draft: NodeEditDraft) = assertEquals(emptyMap<String, Int>(), draft.errors())

    @Test fun anyTlsPoolFieldsUseTheCoreIntegerDurationRangeAndReachTheOutbound() {
        val original = node.copy(type = ProxyType.ANYTLS, password = "secret")
        val draft = NodeEditDraft(original).change("anytlsIdleSessionCheckInterval", " 1m ")
            .change("anytlsIdleSessionTimeout", "6000ms").change("anytlsMinIdleSession", "2")
        assertValid(draft)
        val options = outbound(draft)
        assertEquals("1m", options.getString("idle_session_check_interval"))
        assertEquals("6000ms", options.getString("idle_session_timeout"))
        assertEquals(2, options.getInt("min_idle_session"))
        for (key in listOf("anytlsIdleSessionCheckInterval", "anytlsIdleSessionTimeout")) {
            assertFalse(key in keys(node))
            assertTrue(key in keys(original))
            for (raw in listOf("", "6s", "6000ms", "1m", "1h", "4294967295s")) {
                assertValid(NodeEditDraft(original).change(key, raw))
            }
            for (raw in listOf("30", "0s", "5s", "1ms", "6.5s", "1m30s", "-6s", "4294967296s", "999999999999999999999999h")) {
                assertEquals(raw, R.string.node_edit_invalid_anytls_duration, NodeEditDraft(original).change(key, raw).errors()[key])
            }
        }
        for (raw in listOf("-1", "1.5", "2147483648")) {
            assertEquals(R.string.node_edit_invalid_number,
                NodeEditDraft(original).change("anytlsMinIdleSession", raw).errors()["anytlsMinIdleSession"])
        }
        val defaults = draft.change("anytlsIdleSessionCheckInterval", "").change("anytlsIdleSessionTimeout", "")
            .change("anytlsMinIdleSession", "")
        assertFalse(outbound(defaults).has("idle_session_timeout"))
        assertFalse(outbound(defaults).has("min_idle_session"))
    }

    @Test fun naiveExposesIndependentLeafAndSpkiPinsWithoutExposingUnsupportedTlsPolicy() {
        for (protocol in listOf("https", "quic")) {
            val original = node.copy(type = ProxyType.NAIVE, naiveProtocol = protocol)
            val draft = NodeEditDraft(original).change("allowInsecure", "true")
                .change("tlsCertificatePublicKeySha256", spki)
                .change("tlsCertificateSha256", certificate.chunked(2).joinToString(":"))
            assertValid(draft)
            val tls = outbound(draft).getJSONObject("tls")
            assertTrue(tls.getBoolean("insecure"))
            assertEquals(spki, tls.getString("certificate_public_key_sha256"))
            assertEquals(certificate.chunked(2).joinToString(":"), tls.getString("certificate_sha256"))
            for (key in listOf("fingerprint", "alpn", "tlsMinVersion", "tlsClientKey")) assertFalse(key in keys(original))
        }
    }

    @Test fun certificatePinFormatsAndTrustConflictsAreNotInterchangeable() {
        val original = node.copy(tls = true)
        assertValid(NodeEditDraft(original).change("tlsCertificateSha256", certificate))
        assertValid(NodeEditDraft(original).change("tlsCertificateSha256", certificate.chunked(2).joinToString(" ")))
        assertValid(NodeEditDraft(original).change("tlsCertificateSha256", "$certificate\n$certificate"))
        assertEquals(R.string.node_edit_invalid_certificate_pin,
            NodeEditDraft(original).change("tlsCertificateSha256", spki).errors()["tlsCertificateSha256"])
        assertEquals(R.string.node_edit_invalid_public_key_pin,
            NodeEditDraft(original).change("tlsCertificatePublicKeySha256", certificate).errors()["tlsCertificatePublicKeySha256"])
        for ((key, pin) in listOf("tlsCertificateSha256" to certificate, "tlsCertificatePublicKeySha256" to spki)) {
            for (type in listOf(ProxyType.VLESS, ProxyType.NAIVE, ProxyType.HYSTERIA2)) {
                val draft = NodeEditDraft(original.copy(type = type, password = "secret")).change(key, pin)
                assertEquals(R.string.node_edit_pin_root_conflict, draft.change("tlsCertificate", "PEM").errors()[key])
                assertEquals(R.string.node_edit_pin_root_conflict, draft.change("tlsCertificatePath", "/root.pem").errors()[key])
                assertEquals(R.string.node_edit_invalid_certificate_pin.takeIf { key == "tlsCertificateSha256" }
                    ?: R.string.node_edit_invalid_public_key_pin, draft.change(key, ",").errors()[key])
            }
        }
    }

    @Test fun nativeOptionAliasesAndNewlyOfferedValuesRemainEditable() {
        val vmess = NodeEditDraft(node.copy(type = ProxyType.VMESS))
        for (security in listOf("auto", "any", "aes-128-cfb", "chacha20-ietf-poly1305", "zero")) {
            assertValid(vmess.change("security", security))
        }
        assertEquals(R.string.node_edit_invalid_alter_id, vmess.change("alterId", "65536").errors()["alterId"])
        assertValid(vmess.change("alterId", "65535"))
        assertTrue("aes-128-cfb" in NodeEditFields.byKey.getValue("security").choices(vmess.node()))
        for (type in listOf(ProxyType.NAIVE, ProxyType.TUIC)) {
            val draft = NodeEditDraft(node.copy(type = type, naiveProtocol = "quic", password = "secret"))
            for (control in listOf("bbr2", "new_reno", "newreno", "reno")) assertValid(draft.change("congestionControl", control))
            assertTrue("bbr2" in NodeEditFields.byKey.getValue("congestionControl").choices(draft.node()))
        }
        assertValid(NodeEditDraft(node).change("packetEncoding", "none"))
        assertEquals("none", outbound(NodeEditDraft(node).change("packetEncoding", "none")).getString("packet_encoding"))
        assertEquals(R.string.node_edit_invalid_choice, vmess.change("security", "unsupported").errors()["security"])
        val ss = NodeEditDraft(node.copy(type = ProxyType.SHADOWSOCKS, password = "secret"))
        assertValid(ss.change("method", "chacha20-poly1305"))
        assertEquals(R.string.node_edit_invalid_choice, ss.change("plugin", "unknown").errors()["plugin"])
    }

    @Test fun ignoredCarrierAndProtocolFieldsAreHiddenWithoutErasingThem() {
        val tcp = node.copy(tls = true, transportType = "ws", tcpFastOpen = true,
            tcpMultiPath = true, tcpKeepAlive = "30s", wsMaxEarlyData = 1024)
        val draft = NodeEditDraft(tcp).change("transportType", "quic")
        for (key in listOf("tcpFastOpen", "tcpMultiPath", "disableTcpKeepAlive", "tcpKeepAlive", "tcpKeepAliveInterval",
            "fingerprint", "tlsFragment", "tlsRecordFragment")) assertFalse(key in keys(draft.node()))
        assertEquals(tcp, draft.change("transportType", "ws").node())
        for (options in listOf("mode=quic;tls;mode=websocket", "m\\ode=quic;tls")) {
            assertFalse("tcpFastOpen" in keys(node.copy(type = ProxyType.SHADOWSOCKS, plugin = "v2ray-plugin", pluginOpts = options)))
        }
        assertTrue("tcpFastOpen" in keys(node.copy(type = ProxyType.SHADOWSOCKS,
            plugin = "v2ray-plugin", pluginOpts = "mode=websocket;mode=quic")))
        assertFalse("transportIdleTimeout" in keys(node.copy(transportType = "http")))
        assertTrue("transportIdleTimeout" in keys(node.copy(transportType = "http", tls = true)))
        assertTrue("transportIdleTimeout" in keys(node.copy(transportType = "grpc")))
        for (security in listOf("none", "zero", "aes-128-cfb")) {
            assertFalse("globalPadding" in keys(node.copy(type = ProxyType.VMESS, security = security)))
            assertFalse("authenticatedLength" in keys(node.copy(type = ProxyType.VMESS, security = security)))
        }
        assertFalse("grpcPermitWithoutStream" in NodeEditFields.byKey)
        assertFalse("brutalDebug" in NodeEditFields.byKey)
        assertFalse("tlsKernelTx" in keys(tcp))
        assertFalse("tlsKernelRx" in keys(tcp))
    }

    @Test fun unsupportedImportedTlsSettingsCanBeCleared() {
        for (field in listOf("tlsKernelTx", "tlsKernelRx")) {
            val draft = NodeEditDraft(node.copy(tls = true)).change(field, "true")
            assertTrue(field in keys(draft.node()))
            assertEquals(R.string.node_edit_invalid_choice, draft.errors()[field])
            assertEquals(listOf("", "false"), NodeEditFields.byKey.getValue(field).choices(draft.node()))
            assertValid(draft.change(field, "false"))
            assertValid(draft.change(field, ""))
        }
        for ((field, value) in listOf("fingerprint" to "firefox", "tlsClientKey" to "private key",
            "tlsDisableSni" to "true", "tlsMinVersion" to "1.2", "alpn" to "h2")) {
            val draft = NodeEditDraft(node.copy(type = ProxyType.NAIVE)).change(field, value)
            assertEquals(R.string.node_edit_unsupported_tls_option, draft.errors()[field])
            assertValid(draft.change(field, ""))
        }
    }

    @Test fun disabledUotAndEchRetainFieldsWithoutBlockingValidEdits() {
        val ss = node.copy(type = ProxyType.SHADOWSOCKS, password = "secret", muxEnabled = true,
            udpOverTcpEnabled = false, udpOverTcpVersion = 0)
        val disabled = NodeEditDraft(ss)
        assertValid(disabled)
        assertFalse("udpOverTcpVersion" in keys(ss))
        assertTrue(outbound(disabled).getJSONObject("multiplex").getBoolean("enabled"))
        val uot = disabled.change("udpOverTcpEnabled", "true")
        assertEquals(R.string.node_edit_invalid_choice, uot.errors()["udpOverTcpVersion"])
        for (version in listOf("1", "2")) {
            for (enabled in listOf("true", "")) {
                val combined = uot.change("udpOverTcpVersion", version).change("udpOverTcpEnabled", enabled)
                assertValid(combined)
                val config = outbound(combined)
                assertTrue(config.getJSONObject("multiplex").getBoolean("enabled"))
                assertTrue(config.getJSONObject("udp_over_tcp").getBoolean("enabled"))
                assertEquals(version.toInt(), config.getJSONObject("udp_over_tcp").getInt("version"))
            }
        }
        val tls = node.copy(tls = true, echEnabled = false, echConfig = "retained", fingerprint = "firefox")
        assertValid(NodeEditDraft(tls))
        assertFalse("echConfig" in keys(tls))
        assertEquals("retained", NodeEditDraft(tls).change("name", "Renamed").node().echConfig)
    }

    @Test fun quicVisionRealityAndEchConflictsStayCorrectable() {
        assertEquals(R.string.node_edit_quic_requires_tls, NodeEditDraft(node.copy(transportType = "quic")).errors()["tls"])
        val vision = NodeEditDraft(node.copy(tls = true, flow = "xtls-rprx-vision"))
        assertValid(vision)
        assertEquals(R.string.node_edit_vision_transport_conflict, vision.change("transportType", "ws").errors()["flow"])
        assertTrue("packetEncoding" in vision.change("packetEncoding", "none").errors())
        val reality = NodeEditDraft(node.copy(publicKey = realityKey))
        assertValid(reality)
        assertEquals(R.string.node_edit_reality_tls_conflict, reality.change("allowInsecure", "true").errors()["allowInsecure"])
        assertEquals(R.string.node_edit_reality_tls_conflict, reality.change("tlsDisableSni", "false").errors()["tlsDisableSni"])
        assertEquals(R.string.node_edit_ech_conflict, reality.change("echEnabled", "true").errors()["echEnabled"])
        assertEquals(R.string.node_edit_fingerprint_conflict, reality.change("fingerprint", "android").errors()["fingerprint"])
        for (field in listOf("fingerprint" to "chrome", "tlsFragment" to "true", "tlsRecordFragment" to "true")) {
            val draft = NodeEditDraft(node.copy(tls = true, transportType = "quic")).change(field.first, field.second)
            assertEquals(R.string.node_edit_quic_tls_conflict, draft.errors()[field.first])
            assertTrue(field.first in keys(draft.node()))
        }
        val ech = NodeEditDraft(node.copy(tls = true, echEnabled = true))
        assertValid(ech.change("fingerprint", "chrome_pq"))
        assertEquals(R.string.node_edit_ech_conflict, ech.change("tlsDisableSni", "true").errors()["echEnabled"])
        assertEquals(R.string.node_edit_fingerprint_conflict, ech.change("fingerprint", "firefox").errors()["fingerprint"])
        assertEquals(R.string.node_edit_ech_requires_sni, ech.change("server", "192.0.2.1").errors()["sni"])
        assertEquals(R.string.node_edit_tls_version_conflict, ech.change("tlsMaxVersion", "1.2").errors()["tlsMaxVersion"])
    }

    @Test fun portHoppingAndTuicValidateOnlyTheActiveOptions() {
        val hy2 = NodeEditDraft(node.copy(type = ProxyType.HYSTERIA2, password = "secret", port = 0, serverPorts = "1000:2000"))
        assertValid(hy2)
        assertFalse("port" in keys(hy2.node()))
        assertEquals(R.string.node_edit_invalid_hop_interval, hy2.change("hopInterval", "4s").errors()["hopInterval"])
        assertValid(hy2.change("hopInterval", "5"))
        assertValid(hy2.change("hopInterval", "5000ms"))
        assertTrue("port" in hy2.change("serverPorts", "").errors())
        val tuic = NodeEditDraft(node.copy(type = ProxyType.TUIC, password = "secret"))
        for (heartbeat in listOf("1s", "30000ms", "30s")) assertValid(tuic.change("heartbeat", heartbeat))
        for (heartbeat in listOf("0s", "31s", "0.5s")) {
            assertEquals(R.string.node_edit_invalid_heartbeat, tuic.change("heartbeat", heartbeat).errors()["heartbeat"])
        }
        assertEquals(R.string.node_edit_invalid_uuid, tuic.change("uuid", "{${node.uuid}}").errors()["uuid"])
        assertValid(tuic.change("udpOverStream", "true"))
        assertEquals(R.string.node_edit_tuic_udp_conflict,
            tuic.change("udpOverStream", "true").change("udpRelayMode", "native").errors()["udpOverStream"])
    }

    @Test fun networkPolicyAndWebsocketEarlyDataRejectConflictingFields() {
        val policy = NodeEditDraft(node.copy(networkStrategy = "hybrid"))
        assertEquals(R.string.node_edit_network_policy_conflict, policy.change("bindInterface", "wlan0").errors()["bindInterface"])
        assertEquals(R.string.node_edit_network_policy_conflict, policy.change("tcpFastOpen", "true").errors()["tcpFastOpen"])
        assertValid(policy.change("networkType", "wifi,cellular"))
        assertEquals(R.string.node_edit_invalid_network_types, policy.change("networkType", "mobile").errors()["networkType"])
        val ws = NodeEditDraft(node.copy(transportType = "ws", wsEarlyDataHeaderName = "Sec-WebSocket-Protocol"))
        assertEquals(R.string.node_edit_ws_early_data_conflict, ws.errors()["wsEarlyDataHeaderName"])
        assertValid(ws.change("wsMaxEarlyData", "1024"))
        assertEquals(R.string.node_edit_invalid_headers,
            ws.change("transportHeaders", "{\"X-Test\":\"good\\r\\nInjected: header\"}").errors()["transportHeaders"])
    }
}
