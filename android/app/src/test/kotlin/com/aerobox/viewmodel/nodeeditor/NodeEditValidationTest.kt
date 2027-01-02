package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.nodeOutbound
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
    private fun outbound(draft: NodeEditDraft) = nodeOutbound(draft.node())
    private fun assertValid(draft: NodeEditDraft) = assertEquals(emptyMap<String, Int>(), draft.errors())

    @Test fun httpOnlyOffersNetworksThatIncludeTcp() {
        val http = node.copy(type = ProxyType.HTTP)
        assertEquals(listOf("", "tcp"), NodeEditFields.byKey.getValue("network").choices(http))
        assertTrue(NodeEditDraft(http).change("network", "udp").errors().containsKey("network"))
        assertValid(NodeEditDraft(http).change("network", "tcp"))
        assertTrue(NodeEditFields.byKey.getValue("network").choices(node).contains("udp"))
    }

    @Test fun naiveConcurrencyDoesNotTreatZeroAsTheDefault() {
        val draft = NodeEditDraft(node.copy(type = ProxyType.NAIVE))
        assertEquals(R.string.node_edit_invalid_naive_concurrency,
            draft.change("naiveInsecureConcurrency", "0").errors()["naiveInsecureConcurrency"])
        assertValid(draft.change("naiveInsecureConcurrency", ""))
        val explicit = draft.change("naiveInsecureConcurrency", "3")
        assertValid(explicit)
        assertEquals(3, outbound(explicit).getInt("insecure_concurrency"))
    }

    @Test fun plaintextHttpTransportExposesInapplicableTimeoutsForCorrection() {
        val draft = NodeEditDraft(node.copy(transportType = "http",
            transportIdleTimeout = "5s", transportPingTimeout = "2s"))
        for (key in listOf("transportIdleTimeout", "transportPingTimeout")) {
            assertEquals(R.string.node_edit_transport_http2_timeout_required, draft.errors()[key])
        }
        assertValid(draft.change("tls", "true"))
        assertValid(draft.change("transportType", "grpc"))
        assertValid(draft.change("transportType", "ws"))
        assertValid(draft.change("transportIdleTimeout", "0s").change("transportPingTimeout", ""))
        assertEquals(R.string.node_edit_invalid_duration,
            draft.change("tls", "true").change("transportIdleTimeout", "not-a-duration").errors()["transportIdleTimeout"])
    }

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
        for (security in listOf("auto", "any", "chacha20-ietf-poly1305", "zero")) {
            assertValid(vmess.change("security", security))
        }
        assertFalse("aes-128-cfb" in NodeEditFields.byKey.getValue("security").choices(vmess.node()))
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
        for (security in listOf("none", "zero")) {
            assertFalse("globalPadding" in keys(node.copy(type = ProxyType.VMESS, security = security)))
            assertFalse("authenticatedLength" in keys(node.copy(type = ProxyType.VMESS, security = security)))
        }
        assertFalse("grpcPermitWithoutStream" in keys(tcp))
        assertTrue("tlsKernelTx" in keys(tcp))
        assertTrue("tlsKernelRx" in keys(tcp))
    }

    @Test fun unsupportedImportedTlsSettingsCanBeCleared() {
        for ((field, value) in listOf("fingerprint" to "firefox", "tlsClientKey" to "private key",
            "tlsDisableSni" to "true", "tlsMinVersion" to "1.2", "alpn" to "h2")) {
            val draft = NodeEditDraft(node.copy(type = ProxyType.NAIVE)).change(field, value)
            assertEquals(R.string.node_edit_unsupported_tls_option, draft.errors()[field])
            assertValid(draft.change(field, ""))
        }
    }

    @Test fun xhttpTransportValidatesModesVersionsQuicH3AndExtraJson() {
        val base = NodeEditDraft(node.copy(tls = true, transportType = "xhttp"))
        val visible = keys(base.node())
        for (key in listOf("transportHost", "transportPath", "transportHeaders", "xhttpMode", "xhttpHttpVersion", "xhttpExtra")) {
            assertTrue(key, key in visible)
        }
        assertValid(base.change("xhttpMode", "packet-up").change("xhttpHttpVersion", "h2")
            .change("xhttpExtra", """{"x_padding_bytes":"100-500","no_grpc_header":true}"""))
        assertEquals(R.string.node_edit_invalid_choice, base.change("xhttpMode", "invalid").errors()["xhttpMode"])
        assertEquals(R.string.node_edit_invalid_choice, base.change("xhttpHttpVersion", "h4").errors()["xhttpHttpVersion"])
        assertEquals(R.string.node_edit_invalid_xhttp_extra, base.change("xhttpExtra", "not-json").errors()["xhttpExtra"])
        assertEquals(R.string.node_edit_invalid_xhttp_extra, base.change("xhttpExtra", """{"unknown":1}""").errors()["xhttpExtra"])

        // XHTTP H3 (explicit or auto+alpn=h3) uses QUIC: requires TLS and hides TCP/browser TLS options.
        val h3NoTls = NodeEditDraft(node.copy(tls = false, transportType = "xhttp", xhttpHttpVersion = "h3"))
        assertEquals(R.string.node_edit_quic_requires_tls, h3NoTls.errors()["tls"])
        val h3Tls = h3NoTls.change("tls", "true")
        assertValid(h3Tls)
        for (key in listOf("tcpFastOpen", "tcpMultiPath", "tcpKeepAlive", "fingerprint", "tlsFragment")) {
            assertFalse(key, key in keys(h3Tls.node()))
        }
        val autoH3 = NodeEditDraft(node.copy(tls = false, transportType = "xhttp", alpn = "h3"))
        assertEquals(R.string.node_edit_quic_requires_tls, autoH3.errors()["tls"])

        // REALITY XHTTP allows auto/h2, rejects h1 and h3.
        val reality = NodeEditDraft(node.copy(publicKey = realityKey, transportType = "xhttp"))
        assertValid(reality.change("xhttpHttpVersion", "auto"))
        assertValid(reality.change("xhttpHttpVersion", "h2"))
        assertEquals(R.string.node_edit_xhttp_reality_h2_only,
            reality.change("xhttpHttpVersion", "h1").errors()["xhttpHttpVersion"])
        assertEquals(R.string.node_edit_quic_tls_conflict,
            reality.change("xhttpHttpVersion", "h3").errors()["publicKey"])
    }

    @Test fun kernelTlsRequiresAnOrdinaryUnfragmentedTlsCarrier() {
        for (field in listOf("tlsKernelTx", "tlsKernelRx")) {
            for (valid in listOf(node.copy(tls = true), node.copy(type = ProxyType.NAIVE),
                node.copy(tls = true, transportType = "ws", fingerprint = "chrome"))) {
                val enabled = NodeEditDraft(valid).change(field, "true")
                assertTrue(field in keys(enabled.node()))
                assertValid(enabled)
                assertTrue(outbound(enabled).getJSONObject("tls").getBoolean(if (field == "tlsKernelTx") "kernel_tx" else "kernel_rx"))
            }
            for (invalid in listOf(
                node, node.copy(tls = true, flow = "xtls-rprx-vision"), node.copy(publicKey = realityKey),
                node.copy(tls = true, transportType = "quic"), node.copy(type = ProxyType.NAIVE, naiveProtocol = "quic"),
                node.copy(type = ProxyType.HYSTERIA2, password = "fixture"),
                node.copy(tls = true, tlsFragment = true), node.copy(tls = true, tlsRecordFragment = true)
            )) {
                val enabled = NodeEditDraft(invalid).change(field, "true")
                assertTrue(field in keys(enabled.node()))
                assertEquals(R.string.node_edit_kernel_tls_conflict, enabled.errors()[field])
                assertValid(enabled.change(field, "false"))
                assertValid(enabled.change(field, ""))
            }
        }
        assertThrows(com.aerobox.core.errors.LocalizedException::class.java) {
            outbound(NodeEditDraft(node.copy(tlsKernelTx = true)))
        }
    }

    @Test fun geckoDefaultsRangesAndModeChangesCannotSilentlyIgnoreOptions() {
        val gecko = node.copy(type = ProxyType.HYSTERIA2, password = "secret", obfsType = "gecko", obfsPassword = "密码")
        assertValid(NodeEditDraft(gecko))
        for ((minimum, maximum) in listOf(0 to 0, 1 to 1, 512 to 0, 0 to 512, 2048 to 2048)) {
            assertValid(NodeEditDraft(gecko.copy(obfsMinPacketSize = minimum, obfsMaxPacketSize = maximum)))
        }
        for ((minimum, maximum) in listOf(1201 to 0, 0 to 511, 2048 to 1024)) {
            assertEquals(R.string.node_edit_invalid_obfs_packet_range,
                NodeEditDraft(gecko.copy(obfsMinPacketSize = minimum, obfsMaxPacketSize = maximum)).errors()["obfsMaxPacketSize"])
        }
        for (field in listOf("obfsMinPacketSize", "obfsMaxPacketSize")) {
            for (value in listOf("-1", "1.5", "2147483648")) {
                assertEquals(R.string.node_edit_invalid_number, NodeEditDraft(gecko).change(field, value).errors()[field])
            }
            assertEquals(R.string.node_edit_invalid_obfs_packet_size, NodeEditDraft(gecko).change(field, "2049").errors()[field])
            val configured = NodeEditDraft(gecko).change(field, "0")
            for (mode in listOf("salamander", "")) {
                val changed = configured.change("obfsType", mode)
                assertTrue(field in keys(changed.node()))
                assertEquals(R.string.node_edit_gecko_required, changed.errors()[field])
                assertTrue(outbound(changed).getJSONObject("obfs").has(if (field == "obfsMinPacketSize") "min_packet_size" else "max_packet_size"))
                assertValid(changed.change(field, ""))
            }
        }
        assertValid(NodeEditDraft(gecko).change("obfsPassword", "    "))
        assertEquals(R.string.node_edit_invalid_obfs_password, NodeEditDraft(gecko).change("obfsPassword", "密").errors()["obfsPassword"])
    }

    @Test fun encryptedVisionUsesTheVlessLayerAndValidatesCredentialSyntax() {
        val encryption = "mlkem768x25519plus.native.0rtt.$realityKey"
        val encrypted = NodeEditDraft(node.copy(flow = "xtls-rprx-vision", vlessEncryption = encryption))
        assertValid(encrypted)
        for (transport in listOf("", "ws", "grpc", "http", "httpupgrade")) assertValid(encrypted.change("transportType", transport))
        assertValid(encrypted.change("tls", "true").change("tlsMaxVersion", "1.2").change("tlsKernelTx", "true"))
        assertValid(encrypted.change("publicKey", realityKey))
        assertEquals(R.string.node_edit_vision_transport_conflict, encrypted.change("muxEnabled", "true").errors()["flow"])
        assertTrue("packetEncoding" in encrypted.change("packetEncoding", "none").errors())
        for (disabled in listOf("", "none")) {
            assertEquals(R.string.node_edit_vision_transport_conflict, encrypted.change("vlessEncryption", disabled).errors()["flow"])
            assertValid(encrypted.change("vlessEncryption", disabled).change("flow", ""))
        }
        for (mode in listOf("native", "xorpub", "random")) {
            for (rtt in listOf("0rtt", "1rtt")) {
                assertValid(encrypted.change("vlessEncryption", "mlkem768x25519plus.$mode.$rtt.100-35-100.50-0-20.$realityKey"))
            }
        }
        for (value in listOf("unsupported", "NONE", "mlkem768x25519plus.native.2rtt.$realityKey",
            "mlkem768x25519plus.native.0rtt.100-1-35.$realityKey", "mlkem768x25519plus.native.0rtt.100-35-65554.$realityKey",
            "mlkem768x25519plus.native.0rtt.100-35-100.50-0-30001.$realityKey", "$encryption=", "$encryption.")) {
            assertEquals(value, R.string.node_edit_invalid_vless_encryption, encrypted.change("vlessEncryption", value).errors()["vlessEncryption"])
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

    @Test fun enabledBrutalRequiresBothRatesAndGrpcKeepaliveReachesTheTransport() {
        val original = node.copy(muxEnabled = true)
        val draft = NodeEditDraft(original).change("muxBrutalEnabled", "true")
        for (key in listOf("muxBrutalUpMbps", "muxBrutalDownMbps")) {
            assertEquals(R.string.node_edit_brutal_bandwidth_required, draft.errors()[key])
            assertEquals(R.string.node_edit_brutal_bandwidth_required, draft.change(key, "0").errors()[key])
        }
        val valid = draft.change("muxBrutalUpMbps", "10").change("muxBrutalDownMbps", "20")
        assertValid(valid)
        assertEquals(20, outbound(valid).getJSONObject("multiplex").getJSONObject("brutal").getInt("down_mbps"))
        assertValid(draft.change("muxBrutalEnabled", "false"))
        assertValid(draft.change("muxEnabled", "false"))
        assertEquals(R.string.node_edit_brutal_bandwidth_required,
            NodeEditDraft(original.copy(muxBrutalUpMbps = 10)).errors()["muxBrutalDownMbps"])
        assertEquals(R.string.node_edit_invalid_choice, NodeEditDraft(original).change("muxProtocol", "unknown").errors()["muxProtocol"])

        val grpc = NodeEditDraft(node.copy(transportType = "grpc")).change("grpcPermitWithoutStream", "true")
        assertValid(grpc)
        assertTrue("grpcPermitWithoutStream" in keys(grpc.node()))
        assertTrue(outbound(grpc).getJSONObject("transport").getBoolean("permit_without_stream"))
        assertEquals(true, grpc.change("transportType", "ws").node().grpcPermitWithoutStream)
        assertFalse("grpcPermitWithoutStream" in keys(grpc.change("transportType", "ws").node()))
        assertFalse(outbound(grpc.change("grpcPermitWithoutStream", "")).getJSONObject("transport").has("permit_without_stream"))
    }

    @Test fun quicVisionRealityAndEchConflictsStayCorrectable() {
        assertEquals(R.string.node_edit_quic_requires_tls, NodeEditDraft(node.copy(transportType = "quic")).errors()["tls"])
        val vision = NodeEditDraft(node.copy(tls = true, flow = "xtls-rprx-vision"))
        assertValid(vision)
        assertEquals(R.string.node_edit_vision_transport_conflict, vision.change("transportType", "ws").errors()["flow"])
        assertEquals(R.string.node_edit_vision_transport_conflict, vision.change("muxEnabled", "true").errors()["flow"])
        assertTrue("packetEncoding" in vision.change("packetEncoding", "none").errors())
        val reality = NodeEditDraft(node.copy(publicKey = realityKey))
        assertValid(reality)
        assertEquals(R.string.node_edit_reality_tls_conflict, reality.change("allowInsecure", "true").errors()["allowInsecure"])
        assertEquals(R.string.node_edit_reality_tls_conflict, reality.change("tlsDisableSni", "false").errors()["tlsDisableSni"])
        assertEquals(R.string.node_edit_ech_conflict, reality.change("echEnabled", "true").errors()["echEnabled"])
        assertEquals(R.string.node_edit_invalid_choice, reality.change("fingerprint", "android").errors()["fingerprint"])
        for (field in listOf("fingerprint" to "chrome", "tlsFragment" to "true", "tlsRecordFragment" to "true")) {
            val draft = NodeEditDraft(node.copy(tls = true, transportType = "quic")).change(field.first, field.second)
            assertEquals(R.string.node_edit_quic_tls_conflict, draft.errors()[field.first])
            assertTrue(field.first in keys(draft.node()))
        }
        val ech = NodeEditDraft(node.copy(tls = true, echEnabled = true))
        assertValid(ech.change("fingerprint", "chrome"))
        assertEquals(R.string.node_edit_invalid_choice, ech.change("fingerprint", "chrome_pq").errors()["fingerprint"])
        assertEquals(R.string.node_edit_ech_conflict, ech.change("tlsDisableSni", "true").errors()["echEnabled"])
        assertValid(ech.change("fingerprint", "firefox"))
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

    @Test fun anytlsMetadataChecksUtf8FrameLimitsWithoutChangingText() {
        val base = NodeEditDraft(node.copy(type = ProxyType.ANYTLS, password = "secret"))
        val maximum = "中".repeat(21826) + "x"
        assertValid(base.change("anytlsClientMetadata", maximum))
        for (metadata in listOf("line\nnext", "line\rnext", " \n ", maximum + "x")) {
            assertEquals(R.string.node_edit_invalid_anytls_metadata,
                base.change("anytlsClientMetadata", metadata).errors()["anytlsClientMetadata"])
        }
        val metadata = "  client=value 测试  "
        val draft = base.change("anytlsClientMetadata", metadata).change("anytlsDisableReuse", "true")
        assertValid(draft)
        assertEquals(metadata, outbound(draft).getString("client_metadata"))
        assertTrue(outbound(draft).getBoolean("disable_reuse"))
    }

    @Test fun httpVersionSelectionAndExactKeepaliveDurationsMatchTheCore() {
        val base = NodeEditDraft(node.copy(type = ProxyType.HTTP, uuid = null, tls = true))
        for (duration in listOf("0", "+0", "1ns", "250us", "1µs", "1.5s", "1m30s", "9223372036854775807ns")) {
            assertValid(base.change("httpIdleTimeout", duration).change("httpPingTimeout", duration))
        }
        for (duration in listOf("0.5ns", "1.s", "-1s", "9223372036854775808ns", "1.0000000000000000001s", "forever")) {
            assertEquals(duration, R.string.node_edit_invalid_duration, base.change("httpIdleTimeout", duration).errors()["httpIdleTimeout"])
        }
        assertEquals(R.string.node_edit_invalid_choice, base.change("httpVersion", "3").errors()["httpVersion"])
        val explicit = base.change("httpVersion", "2")
        assertValid(explicit.change("tls", "false"))
        for (headers in listOf("Host: example.invalid", "{\"hOsT\":\"\"}", "{\"Host\":[]}")) {
            assertEquals(R.string.node_edit_http2_header_conflict,
                explicit.change("transportHeaders", headers).errors()["httpVersion"])
        }
        assertEquals(R.string.node_edit_http2_header_conflict, explicit.change("transportPath", "/").errors()["httpVersion"])
        val automatic = base.change("httpIdleTimeout", "1s")
        assertEquals(R.string.node_edit_http2_timeout_required, automatic.change("transportHost", "h1.example").errors()["httpIdleTimeout"])
        assertEquals(R.string.node_edit_http2_timeout_required, automatic.change("httpVersion", "1").errors()["httpIdleTimeout"])
        assertValid(base.change("httpVersion", "1").change("httpIdleTimeout", "0s").change("httpPingTimeout", "0s"))
    }

    @Test fun tlsTimeoutAndChainPinsUseTheirOwnUnitsAndTrustRules() {
        val base = NodeEditDraft(node.copy(tls = true))
        for (duration in listOf("0", "+0", "250ms", "1.5s", "1m30s", "1000us", "4294967295ms")) {
            assertValid(base.change("tlsHandshakeTimeout", duration))
        }
        for (duration in listOf("1us", "0.5ms", "4294967296ms", "-1s", "1.s", "0.0000000011s")) {
            assertEquals(duration, R.string.node_edit_invalid_tls_timeout,
                base.change("tlsHandshakeTimeout", duration).errors()["tlsHandshakeTimeout"])
        }
        for (type in listOf(ProxyType.VLESS, ProxyType.TROJAN, ProxyType.NAIVE, ProxyType.HYSTERIA2, ProxyType.TUIC)) {
            val draft = NodeEditDraft(node.copy(type = type, tls = true, password = "secret"))
                .change("tlsHandshakeTimeout", "1.5s").change("tlsCertificateChainSha256", spki)
            assertValid(draft)
            assertEquals(spki, outbound(draft).getJSONObject("tls").getString("certificate_chain_sha256"))
            assertEquals(R.string.node_edit_pin_root_conflict,
                draft.change("tlsCertificatePath", "/root.pem").errors()["tlsCertificateChainSha256"])
            assertEquals(R.string.node_edit_invalid_chain_pin,
                draft.change("tlsCertificateChainSha256", certificate).errors()["tlsCertificateChainSha256"])
        }
        val reality = base.change("publicKey", realityKey).change("tlsHandshakeTimeout", "250ms")
        assertValid(reality)
        assertEquals(R.string.node_edit_reality_tls_conflict,
            reality.change("tlsCertificateChainSha256", spki).errors()["tlsCertificateChainSha256"])
    }

    @Test fun hysteriaRandomHoppingUsesDefaultMinAndRequiresConfiguredPorts() {
        val base = NodeEditDraft(node.copy(type = ProxyType.HYSTERIA2, password = "secret", serverPorts = "443,8443"))
        for (congestion in listOf("", "bbr", "reno")) assertValid(base.change("congestionControl", congestion))
        for (congestion in listOf("cubic", "bbr2", "new_reno")) {
            assertEquals(congestion, R.string.node_edit_invalid_choice, base.change("congestionControl", congestion).errors()["congestionControl"])
        }
        assertValid(base.change("hopInterval", "0").change("hopIntervalMax", "30s"))
        assertValid(base.change("hopInterval", "5000ms").change("hopIntervalMax", "1m"))
        assertEquals(R.string.node_edit_invalid_hop_interval_max, base.change("hopIntervalMax", "29s").errors()["hopIntervalMax"])
        assertEquals(R.string.node_edit_invalid_hop_interval_max, base.change("hopIntervalMax", "1.5s").errors()["hopIntervalMax"])
        val hopping = base.change("hopInterval", "10s").change("hopIntervalMax", "30s").change("serverPorts", "")
        assertEquals(R.string.node_edit_hopping_requires_ports, hopping.errors()["hopInterval"])
        assertEquals(R.string.node_edit_hopping_requires_ports, hopping.errors()["hopIntervalMax"])
        assertTrue("hopIntervalMax" in keys(hopping.node()))
        assertEquals("30s", outbound(hopping).getString("hop_interval_max"))
    }

    @Test fun tsubasaFieldsHideTlsAndTcpOptionsAndValidatePathsRange() {
        val base = NodeEditDraft(node.copy(type = ProxyType.TSUBASA, password = "secret"))
        val visible = keys(base.node())
        assertTrue("password" in visible)
        assertTrue("tsubasaObfs" in visible)
        assertTrue("tsubasaFec" in visible)
        assertTrue("tsubasaPaths" in visible)
        assertFalse("tsubasaAlso" in visible)
        val multi = base.change("tsubasaPaths", "2")
        assertTrue("tsubasaAlso" in keys(multi.node()))
        val extra = multi.change("tsubasaAlso", " 192.0.2.1:443,[2001:db8::1]:8443 ")
        assertEquals("192.0.2.1:443,[2001:db8::1]:8443", outbound(extra).getString("also"))
        assertFalse(outbound(extra.change("tsubasaAlso", "")).has("also"))
        assertTrue("tsubasaPorts" in visible)
        val withPorts = base.change("tsubasaPorts", " 443,8443 ")
        assertTrue(withPorts.errors().isEmpty())
        assertEquals("443,8443", outbound(withPorts).getString("ports"))
        assertEquals(R.string.node_edit_invalid_tsubasa_ports, base.change("tsubasaPorts", "443,443").errors()["tsubasaPorts"])
        assertEquals(R.string.node_edit_invalid_tsubasa_ports, base.change("tsubasaPorts", "0").errors()["tsubasaPorts"])
        assertTrue("tsubasaPq" in visible)
        assertFalse("tsubasaObfsMode" in visible)
        assertFalse("tls" in visible)
        assertFalse("sni" in visible)
        assertFalse("tcpFastOpen" in visible)
        assertFalse("tcpMultiPath" in visible)
        assertFalse("tcpKeepAlive" in visible)
        assertTrue("udpFragment" in visible)

        val obfs = base.change("tsubasaObfs", "true")
        assertTrue("tsubasaObfsMode" in keys(obfs.node()))
        assertValid(obfs.change("tsubasaObfsMode", "tls").change("tsubasaFec", "true").change("tsubasaPaths", "4").change("tsubasaPq", "false"))
        assertEquals(R.string.node_edit_invalid_choice, obfs.change("tsubasaObfsMode", "quic").errors()["tsubasaObfsMode"])
        assertEquals(R.string.node_edit_invalid_tsubasa_paths, base.change("tsubasaPaths", "0").errors()["tsubasaPaths"])
        assertEquals(R.string.node_edit_invalid_tsubasa_paths, base.change("tsubasaPaths", "17").errors()["tsubasaPaths"])
        assertEquals(R.string.node_edit_invalid_tsubasa_hop, base.change("tsubasaHop", "10s").errors()["tsubasaHop"])
        assertValid(base.change("tsubasaHop", "10m"))
        assertEquals(R.string.node_edit_required, base.change("password", "").errors()["password"])

        val quicLook = base.change("tsubasaLook", "quic")
        assertTrue("sni" in keys(quicLook.node()))
        assertValid(quicLook.change("sni", "www.bing.com").change("tsubasaHop", "10m"))
        assertEquals(R.string.node_edit_tsubasa_look_conflict, quicLook.change("tsubasaObfs", "true").errors()["tsubasaObfs"])
        assertEquals(R.string.node_edit_tsubasa_look_conflict, quicLook.change("tsubasaPq", "false").errors()["tsubasaPq"])
        assertEquals(R.string.node_edit_tsubasa_sni_requires_look, base.change("sni", "www.bing.com").errors()["sni"])
    }
}
