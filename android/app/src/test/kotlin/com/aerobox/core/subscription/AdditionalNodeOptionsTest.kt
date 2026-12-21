package com.aerobox.core.subscription

import com.aerobox.R
import com.aerobox.core.config.nodeOutbound
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.connectionFingerprint
import com.aerobox.viewmodel.nodeeditor.NodeEditDraft
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class AdditionalNodeOptionsTest {
    private val pin = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
    private val otherPin = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })
    private val encryption = "mlkem768x25519plus.native.0rtt." + Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { 1 })

    @Test fun geckoPaddingSizesAndSecretWhitespaceSurviveImportEditAndConfigGeneration() {
        val nodes = listOf(
            clash("hysteria2", "obfs: gecko\nobfs-password: '    '\nobfs-min-packet-size: 0\nobfs-max-packet-size: 0").nodes.single(),
            json("hysteria2", "\"obfs\":{\"type\":\"gecko\",\"password\":\"    \",\"min_packet_size\":0,\"max_packet_size\":0}").nodes.single()
        )
        for (node in nodes) {
            assertEquals("gecko", node.obfsType)
            assertEquals("    ", node.obfsPassword)
            assertEquals(0, node.obfsMinPacketSize)
            assertEquals(0, node.obfsMaxPacketSize)
            val defaults = NodeEditDraft(node)
            assertTrue(defaults.errors().toString(), defaults.errors().isEmpty())
            assertEquals(0, nodeOutbound(node).getJSONObject("obfs").getInt("min_packet_size"))
            val draft = defaults.change("obfsMinPacketSize", "1").change("obfsMaxPacketSize", "2048")
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val obfs = nodeOutbound(draft.node()).getJSONObject("obfs")
            assertEquals(1, obfs.getInt("min_packet_size"))
            assertEquals(2048, obfs.getInt("max_packet_size"))
            assertEquals("    ", obfs.getString("password"))
            val restored = restore(draft.node())
            assertEquals(draft.node().obfsType, restored.obfsType)
            assertEquals(draft.node().obfsPassword, restored.obfsPassword)
            assertEquals(draft.node().obfsMinPacketSize, restored.obfsMinPacketSize)
            assertEquals(draft.node().obfsMaxPacketSize, restored.obfsMaxPacketSize)
            assertNotEquals(node.connectionFingerprint(), restored.connectionFingerprint())
            val cleared = draft.change("obfsMinPacketSize", "").change("obfsMaxPacketSize", "")
            assertFalse(nodeOutbound(cleared.node()).getJSONObject("obfs").has("min_packet_size"))
        }
    }

    @Test fun vlessEncryptionRemainsSeparateFromTlsAndSurvivesEditing() {
        val nodes = listOf(
            clash("vless", "uuid: test-id\nflow: xtls-rprx-vision\nencryption: $encryption").nodes.single(),
            json("vless", "\"uuid\":\"test-id\",\"flow\":\"xtls-rprx-vision\",\"encryption\":\"$encryption\"").nodes.single()
        )
        for (node in nodes) {
            assertEquals(encryption, node.vlessEncryption)
            assertFalse(node.tls)
            val draft = NodeEditDraft(node).change("transportType", "ws").change("transportPath", "/encrypted")
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val options = nodeOutbound(draft.node())
            assertEquals(encryption, options.getString("encryption"))
            assertEquals("xtls-rprx-vision", options.getString("flow"))
            assertEquals("ws", options.getJSONObject("transport").getString("type"))
            assertFalse(options.has("tls"))
            val restored = restore(draft.node())
            assertEquals(encryption, restored.vlessEncryption)
            assertEquals(draft.node().flow, restored.flow)
            assertEquals(draft.node().transportType, restored.transportType)
            val disabled = draft.change("vlessEncryption", "none").change("flow", "")
            assertTrue(disabled.errors().toString(), disabled.errors().isEmpty())
            assertEquals("none", nodeOutbound(disabled.node()).getString("encryption"))
            assertNotEquals(node.connectionFingerprint(), disabled.node().connectionFingerprint())
            assertFalse(nodeOutbound(disabled.change("vlessEncryption", "").node()).has("encryption"))
        }
    }

    @Test fun kernelTlsDirectionsRemainIndependentAcrossFormatsAndNaiveTcp() {
        val nodes = listOf(
            clash("https", "kernel-tx: true\nkernel-rx: false").nodes.single(),
            json("http", "\"tls\":{\"enabled\":true,\"kernel_tx\":true,\"kernel_rx\":false}").nodes.single(),
            clash("naive", "kernel-tx: true\nkernel-rx: false").nodes.single()
        )
        for (node in nodes) {
            assertEquals(true, node.tlsKernelTx)
            assertEquals(false, node.tlsKernelRx)
            val draft = NodeEditDraft(node).change("tlsKernelTx", "false").change("tlsKernelRx", "true")
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val tls = nodeOutbound(draft.node()).getJSONObject("tls")
            assertFalse(tls.getBoolean("kernel_tx"))
            assertTrue(tls.getBoolean("kernel_rx"))
            val restored = restore(draft.node())
            assertEquals(false, restored.tlsKernelTx)
            assertEquals(true, restored.tlsKernelRx)
        }
    }

    @Test fun anytlsMetadataAndReuseSurviveImportEditingAndConfigGenerationWithoutTrimming() {
        val metadata = "  AeroBox 测试=one  "
        val nodes = listOf(
            clash("anytls", "client-metadata: '$metadata'\ndisable-reuse: false").nodes.single(),
            json("anytls", "\"client_metadata\":\"$metadata\",\"disable_reuse\":false").nodes.single()
        )
        for (node in nodes) {
            assertEquals(metadata, node.anytlsClientMetadata)
            assertEquals(false, node.anytlsDisableReuse)
            val draft = NodeEditDraft(node).change("anytlsClientMetadata", "$metadata=two ")
                .change("anytlsDisableReuse", "true")
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val options = nodeOutbound(draft.node())
            assertEquals("$metadata=two ", options.getString("client_metadata"))
            assertTrue(options.getBoolean("disable_reuse"))
            val restored = restore(draft.node())
            assertEquals(draft.node().anytlsClientMetadata, restored.anytlsClientMetadata)
            assertEquals(draft.node().anytlsDisableReuse, restored.anytlsDisableReuse)
            assertNotEquals(node.connectionFingerprint(), restored.connectionFingerprint())
            assertNull(draft.change("anytlsClientMetadata", "").change("anytlsDisableReuse", "").node().anytlsClientMetadata)
        }
    }

    @Test fun httpVersionAndKeepalivePreserveAutomaticZeroAndExplicitFalse() {
        for ((version, duration) in listOf(0 to "1.5s", 1 to "0s", 2 to "250us")) {
            val nodes = listOf(
                clash("https", "http-version: $version\ndisable-version-fallback: false\nidle-timeout: $duration\nping-timeout: 0s").nodes.single(),
                json("http", "\"version\":$version,\"disable_version_fallback\":false,\"idle_timeout\":\"$duration\",\"ping_timeout\":\"0s\",\"tls\":{\"enabled\":true}").nodes.single()
            )
            for (node in nodes) {
                assertEquals(version, node.httpVersion)
                assertEquals(false, node.httpDisableVersionFallback)
                assertEquals(duration, node.httpIdleTimeout)
                assertEquals("0s", node.httpPingTimeout)
                val draft = NodeEditDraft(node).change("httpDisableVersionFallback", "true")
                assertTrue(draft.errors().toString(), draft.errors().isEmpty())
                val config = nodeOutbound(draft.node())
                assertEquals(version, config.getInt("version"))
                assertTrue(config.getBoolean("disable_version_fallback"))
                assertEquals(duration, config.getString("idle_timeout"))
                assertEquals("0s", config.getString("ping_timeout"))
                val restored = restore(draft.node())
                assertEquals(draft.node().httpVersion, restored.httpVersion)
                assertEquals(draft.node().httpDisableVersionFallback, restored.httpDisableVersionFallback)
                assertEquals(draft.node().httpIdleTimeout, restored.httpIdleTimeout)
                assertEquals(draft.node().httpPingTimeout, restored.httpPingTimeout)
            }
        }
    }

    @Test fun tlsHandshakeTimeoutAndBase64ChainPinsRemainDistinctFromLeafAndSpkiPins() {
        val nodes = listOf(
            clash("anytls", "handshake-timeout: 2\ncertificate-chain-sha256: ['$pin', '$otherPin']").nodes.single(),
            json("anytls", "\"tls\":{\"enabled\":true,\"handshake_timeout\":\"2s\",\"certificate_chain_sha256\":[\"$pin\",\"$otherPin\"]}").nodes.single()
        )
        for (node in nodes) {
            assertEquals("2s", node.tlsHandshakeTimeout)
            assertEquals("$pin,$otherPin", node.tlsCertificateChainSha256)
            assertNull(node.tlsCertificateSha256)
            assertNull(node.tlsCertificatePublicKeySha256)
            val draft = NodeEditDraft(node).change("tlsHandshakeTimeout", "1.5s").change("tlsCertificateChainSha256", otherPin)
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val tls = nodeOutbound(draft.node()).getJSONObject("tls")
            assertEquals("1.5s", tls.getString("handshake_timeout"))
            assertEquals(otherPin, tls.getString("certificate_chain_sha256"))
            val restored = restore(draft.node())
            assertEquals(draft.node().tlsHandshakeTimeout, restored.tlsHandshakeTimeout)
            assertEquals(draft.node().tlsCertificateChainSha256, restored.tlsCertificateChainSha256)
            assertEquals(R.string.node_edit_pin_root_conflict,
                draft.change("tlsCertificatePath", "/root.pem").errors()["tlsCertificateChainSha256"])
        }
    }

    @Test fun hysteriaCongestionLossCompensationAndRandomHoppingReachTheOutbound() {
        val nodes = listOf(
            clash("hysteria2", "ports: '443,8443'\ncongestion-controller: reno\ndisable-loss-compensation: false\nhop-interval: 10-30").nodes.single(),
            json("hysteria2", "\"server_ports\":[\"443\",\"8443\"],\"congestion_control\":\"reno\",\"disable_loss_compensation\":false,\"hop_interval\":\"10s\",\"hop_interval_max\":\"30s\"").nodes.single()
        )
        for (node in nodes) {
            assertEquals("reno", node.congestionControl)
            assertEquals(false, node.hysteria2DisableLossCompensation)
            assertEquals("10s", node.hopInterval)
            assertEquals("30s", node.hopIntervalMax)
            val draft = NodeEditDraft(node).change("hysteria2DisableLossCompensation", "true").change("hopIntervalMax", "1m")
            assertTrue(draft.errors().toString(), draft.errors().isEmpty())
            val config = nodeOutbound(draft.node())
            assertEquals("reno", config.getString("congestion_control"))
            assertTrue(config.getBoolean("disable_loss_compensation"))
            assertEquals("10s", config.getString("hop_interval"))
            assertEquals("1m", config.getString("hop_interval_max"))
            val restored = restore(draft.node())
            assertEquals(draft.node().hysteria2DisableLossCompensation, restored.hysteria2DisableLossCompensation)
            assertEquals(draft.node().hopIntervalMax, restored.hopIntervalMax)
            assertEquals(R.string.node_edit_invalid_hop_interval_max, draft.change("hopIntervalMax", "5s").errors()["hopIntervalMax"])
            assertEquals(R.string.node_edit_hopping_requires_ports, draft.change("serverPorts", "").errors()["hopIntervalMax"])
        }
    }

    @Test fun queryOptionsUseTheSameTypedFieldsBeforeUriEndpointParsing() {
        val base = ProxyNode(name = "query", type = ProxyType.ANYTLS, server = "proxy.example", port = 443, password = "fixture")
        val queries = listOf(
            base to "client_metadata=AeroBox=Android&disable_reuse=false&handshake_timeout=250ms&certificate_chain_sha256=$pin",
            base.copy(type = ProxyType.HTTP, tls = true) to "version=0&disable_version_fallback=true&idle_timeout=1.5s&ping_timeout=250us",
            base.copy(type = ProxyType.HYSTERIA2, serverPorts = "443,8443") to "congestion-controller=reno&disable-loss-compensation=true&hop-interval=10s&hop-interval-max=30s&obfs=gecko&obfs-password=fixture&minPacketSize=0&maxPacketSize=2048",
            base.copy(type = ProxyType.VLESS, uuid = "test-id", tls = true, flow = "xtls-rprx-vision") to "encryption=$encryption&kernel_tx=true&kernel_rx=false"
        )
        for ((node, query) in queries) {
            val parsed = ImportedNodeOptions.read(node.type, UriNodeParser.parseUriParams(query), ImportedNodeOptions.Format.URI).applyTo(node)
            assertTrue(NodeEditDraft(parsed).errors().toString(), NodeEditDraft(parsed).errors().isEmpty())
            val restored = restore(parsed)
            assertEquals(parsed.anytlsClientMetadata, restored.anytlsClientMetadata)
            assertEquals(parsed.anytlsDisableReuse, restored.anytlsDisableReuse)
            assertEquals(parsed.httpVersion, restored.httpVersion)
            assertEquals(parsed.httpDisableVersionFallback, restored.httpDisableVersionFallback)
            assertEquals(parsed.httpIdleTimeout, restored.httpIdleTimeout)
            assertEquals(parsed.httpPingTimeout, restored.httpPingTimeout)
            assertEquals(parsed.tlsHandshakeTimeout, restored.tlsHandshakeTimeout)
            assertEquals(parsed.tlsCertificateChainSha256, restored.tlsCertificateChainSha256)
            assertEquals(parsed.hysteria2DisableLossCompensation, restored.hysteria2DisableLossCompensation)
            assertEquals(parsed.hopIntervalMax, restored.hopIntervalMax)
            assertEquals(parsed.obfsType, restored.obfsType)
            assertEquals(parsed.obfsPassword, restored.obfsPassword)
            assertEquals(parsed.obfsMinPacketSize, restored.obfsMinPacketSize)
            assertEquals(parsed.obfsMaxPacketSize, restored.obfsMaxPacketSize)
            assertEquals(parsed.vlessEncryption, restored.vlessEncryption)
            assertEquals(parsed.tlsKernelTx, restored.tlsKernelTx)
            assertEquals(parsed.tlsKernelRx, restored.tlsKernelRx)
        }
    }

    @Test fun invalidTypesAndConflictingAliasesCannotBecomeAbsentDefaults() {
        for ((type, field, raw) in listOf(
            Triple("anytls", "client_metadata", "123"),
            Triple("anytls", "disable_reuse", "\"wrong\""),
            Triple("http", "version", "1.5"),
            Triple("http", "version", "2147483648"),
            Triple("http", "idle_timeout", "2"),
            Triple("hysteria2", "disable_loss_compensation", "\"wrong\""),
            Triple("hysteria2", "hop_interval_max", "true"),
            Triple("hysteria2", "obfs.min_packet_size", "1.5"),
            Triple("hysteria2", "obfs.max_packet_size", "\"512\""),
            Triple("hysteria2", "obfs.min_packet_size", "2147483648"),
            Triple("vless", "encryption", "true"),
            Triple("anytls", "tls.kernel_tx", "\"wrong\""),
            Triple("anytls", "tls.kernel_rx", "1"),
            Triple("anytls", "tls.handshake_timeout", "true"),
            Triple("anytls", "tls.certificate_chain_sha256", "[123]")
        )) {
            val jsonField = if ('.' in field) "\"${field.substringBefore('.')}\":{\"enabled\":true,\"${field.substringAfter('.')}\":$raw}" else "\"$field\":$raw"
            val result = json(type, jsonField)
            assertTrue("$field/$raw", result.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
        }
        for (result in listOf(
            clash("http", "http-version: 1\nversion: 2").diagnostics,
            json("http", "\"version\":1,\"http_version\":2").diagnostics
        )) assertEquals(mapOf("invalid_node_option:version" to 1), result.reasonCounts)
        assertEquals(mapOf("invalid_node_option:disable_reuse" to 1),
            UriNodeParser.parseUriList("anytls://fixture@proxy.example:443?disable_reuse=wrong").diagnostics.reasonCounts)
        assertEquals(mapOf("invalid_node_option:obfs.min_packet_size" to 1),
            clash("hysteria2", "obfs: gecko\nobfs-min-packet-size: '512'").diagnostics.reasonCounts)
        for (query in listOf("minPacketSize=1.5", "minPacketSize=2147483648", "minPacketSize=512&obfs-min-packet-size=512")) {
            assertEquals(mapOf("invalid_node_option:obfs.min_packet_size" to 1),
                UriNodeParser.parseUriList("hy2://fixture@proxy.example:443?obfs=gecko&$query").diagnostics.reasonCounts)
        }
    }

    @Test fun xhttpOptionsSurviveUriClashJsonImportEditingAndConfigGeneration() {
        val extraQuery = """{"headers":{"X-Token":"secret"},"xPaddingBytes":"100-500","scMaxEachPostBytes":500000,"noGRPCHeader":true,"sessionIDPlacement":"header","sessionIDKey":"X-Session","seqPlacement":"query","seqKey":"seq","uplinkHTTPMethod":"PUT"}"""
        val uriNode = ImportedNodeOptions.read(
            ProxyType.VLESS,
            UriNodeParser.parseUriParams("type=xhttp&mode=packet-up&http_version=h2&extra=$extraQuery"),
            ImportedNodeOptions.Format.URI
        ).applyTo(
            ProxyNode(
                name = "xhttp-uri",
                type = ProxyType.VLESS,
                server = "proxy.example",
                port = 443,
                uuid = "00000000-0000-4000-8000-000000000001",
                tls = true,
                transportPath = "/xhttp",
                transportHost = "cdn.example"
            )
        )
        val clashNode = clash(
            "vless",
            """
            uuid: 00000000-0000-4000-8000-000000000001
            tls: true
            network: xhttp
            xhttp-opts:
              path: /xhttp
              host: cdn.example
              mode: packet-up
              http-version: h2
              headers:
                X-Token: secret
              x-padding-bytes: 100-500
              sc-max-each-post-bytes: 500000
              no-grpc-header: true
              session-id-placement: header
              session-id-key: X-Session
              seq-placement: query
              seq-key: seq
              uplink-http-method: PUT
            """.trimIndent()
        ).nodes.single()
        val jsonNode = json(
            "vless",
            """"uuid":"00000000-0000-4000-8000-000000000001","tls":{"enabled":true},"transport":{"type":"xhttp","path":"/xhttp","host":"cdn.example","mode":"packet-up","http_version":"h2","headers":{"X-Token":"secret"},"x_padding_bytes":"100-500","sc_max_each_post_bytes":500000,"no_grpc_header":true,"session_id_placement":"header","session_id_key":"X-Session","seq_placement":"query","seq_key":"seq","uplink_http_method":"PUT"}"""
        ).nodes.single()

        for (node in listOf(uriNode, clashNode, jsonNode)) {
            assertEquals("xhttp", node.transportType)
            assertEquals("/xhttp", node.transportPath)
            assertEquals("cdn.example", node.transportHost)
            assertEquals("packet-up", node.xhttpMode)
            assertEquals("h2", node.xhttpHttpVersion)
            assertTrue(NodeEditDraft(node).errors().toString(), NodeEditDraft(node).errors().isEmpty())
            val transport = nodeOutbound(node).getJSONObject("transport")
            assertEquals("xhttp", transport.getString("type"))
            assertEquals("/xhttp", transport.getString("path"))
            assertEquals("cdn.example", transport.getString("host"))
            assertEquals("packet-up", transport.getString("mode"))
            assertEquals("h2", transport.getString("http_version"))
            assertEquals("secret", transport.getJSONObject("headers").getString("X-Token"))
            assertEquals("100-500", transport.getString("x_padding_bytes"))
            assertEquals(500000, transport.getInt("sc_max_each_post_bytes"))
            assertTrue(transport.getBoolean("no_grpc_header"))
            assertEquals("header", transport.getString("session_id_placement"))
            assertEquals("X-Session", transport.getString("session_id_key"))
            assertEquals("query", transport.getString("seq_placement"))
            assertEquals("seq", transport.getString("seq_key"))
            assertEquals("PUT", transport.getString("uplink_http_method"))
            val restored = restore(node)
            assertEquals(node.xhttpMode, restored.xhttpMode)
            assertEquals(node.xhttpHttpVersion, restored.xhttpHttpVersion)
            assertEquals(node.xhttpExtra, restored.xhttpExtra)
            assertEquals(node.transportHeaders, restored.transportHeaders)
        }

        // Invalid URI extra JSON is rejected cleanly.
        val badUri = UriNodeParser.parseUriList(
            "vless://00000000-0000-4000-8000-000000000001@proxy.example:443?type=xhttp&extra=not-json"
        )
        assertTrue(badUri.nodes.isEmpty())
        assertEquals(mapOf("invalid_node_option:extra" to 1), badUri.diagnostics.reasonCounts)
    }

    private fun clash(type: String, fields: String) = requireNotNull(ClashParser.parseClashYaml(
        "proxies:\n- name: test\n  type: $type\n  server: proxy.example\n  port: 443\n  password: fixture\n" + fields.prependIndent("  ")
    ))
    private fun json(type: String, fields: String) = JsonNodeParser.parseJsonContent(
        """{"type":"$type","tag":"test","server":"proxy.example","server_port":443,"password":"fixture",$fields}"""
    )
    private fun restore(node: ProxyNode) = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
}
