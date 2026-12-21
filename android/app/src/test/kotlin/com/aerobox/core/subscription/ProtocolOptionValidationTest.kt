package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProtocolOptionValidationTest {
    private fun json(type: String, options: String) = JsonNodeParser.parseJsonContent(
        """{"type":"$type","tag":"fixture","server":"proxy.test","server_port":443,"password":"secret",$options}"""
    )

    private fun clash(type: String, options: String) = requireNotNull(ClashParser.parseClashYaml(
        "proxies:\n  - name: fixture\n    type: $type\n    server: proxy.test\n    port: 443\n    password: secret\n" +
            options.lineSequence().joinToString("\n") { "    $it" }
    ))


    @Test fun invalidExplicitPortsCannotBeTruncatedOrReplacedByDefaults() {
        fun jsonPort(fields: String) = JsonNodeParser.parseJsonContent(
            """{"type":"naive","server":"proxy.test","tag":"test"$fields}"""
        )
        fun clashPort(fields: String) = requireNotNull(ClashParser.parseClashYaml(
            "proxies:\n  - name: fixture\n    type: naive\n    server: proxy.test$fields"
        ))
        for (raw in listOf("0", "-1", "65536", "1080.9", "4294968376", "true", "null", "\"1080.9\"")) {
            for (key in listOf("port", "server_port")) {
                val result = jsonPort(""","$key":$raw""")
                assertEquals(raw, mapOf("invalid_node_option:$key" to 1), result.diagnostics.reasonCounts)
                assertTrue(result.nodes.isEmpty())
            }
            val clash = clashPort("\n    port: $raw")
            assertEquals(raw, mapOf("invalid_node_option:port" to 1), clash.diagnostics.reasonCounts)
            assertTrue(clash.nodes.isEmpty())
        }
        assertEquals(443, jsonPort("").nodes.single().port)
        assertEquals(443, clashPort("").nodes.single().port)
        assertEquals(65535, jsonPort(""","server_port":"65535"""").nodes.single().port)
        assertEquals(1, clashPort("\n    port: 1").nodes.single().port)
        assertNull(UriNodeParser.parseServerPort("[::1]:65536"))
        assertNull(UriNodeParser.firstPortFromPortList("1080.9,443"))
        assertEquals(443, UriNodeParser.firstPortFromPortList("443:445,8443"))
    }

    @Test fun transportAndNetworkMustSurviveConversionTogether() {
        for ((type, options) in listOf(
            "socks" to """"transport":{"type":"ws"}""",
            "naive" to """"quic":true,"transport":{"type":"ws"}""",
            "vless" to """"network":"wrong","transport":{"type":"ws"}""",
            "vless" to """"network":"grpc","transport":{"type":"ws"}""",
            "vless" to """"transport":"ws"""",
            "vless" to """"transport":{"path":"/ws"}""",
            "http" to """"network":"udp""""
        )) {
            val batch = json(type, options)
            assertTrue(options, batch.nodes.isEmpty())
            assertTrue(options, batch.diagnostics.reasonCounts.keys.single().startsWith("invalid_node_option:"))
        }
        assertTrue(clash("socks5", "network: ws").nodes.isEmpty())
        val socks = clash("socks5", "ws-opts: {path: /ws}").nodes.single()
        assertFalse(nodeOutbound(socks).has("transport"))
        assertTrue(clash("http", "network: udp").nodes.isEmpty())
        for (policy in listOf("tcp", "udp")) {
            val node = json("vless", """"network":"$policy","transport":{"type":"ws","path":"/ws"}""").nodes.single()
            val outbound = nodeOutbound(node)
            assertEquals(policy, outbound.getString("network"))
            assertEquals("ws", outbound.getJSONObject("transport").getString("type"))
        }
        for ((type, params) in listOf(
            ProxyType.HTTP to mapOf("network" to "udp"),
            ProxyType.SOCKS to mapOf("type" to "ws"),
            ProxyType.VLESS to mapOf("type" to "ws", "network" to "wrong")
        )) {
            assertThrows(ImportedNodeOptions.InvalidField::class.java) {
                ImportedNodeOptions.read(type, params, ImportedNodeOptions.Format.URI)
            }
        }
    }

    @Test fun protocolIntegersKeepExplicitValuesAndRejectFractionalOrOverflowingInput() {
        for (number in listOf(-1, 0, 8)) {
            val naive = listOf(json("naive", "\"insecure_concurrency\":$number").nodes.single(),
                clash("naive", "insecure-concurrency: $number").nodes.single())
            val ws = listOf(json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":$number}").nodes.single(),
                clash("vless", "network: ws\nws-opts: {max-early-data: $number}").nodes.single())
            naive.forEach { assertEquals(number, nodeOutbound(it).getInt("insecure_concurrency")) }
            ws.forEach { assertEquals(number, nodeOutbound(it).getJSONObject("transport").getInt("max_early_data")) }
        }
        // Legacy alterId/aid fields in subscriptions are ignored cleanly.
        for (node in listOf(
            json("vmess", "\"aid\":\"8\"").nodes.single(),
            clash("vmess", "alterId: 64").nodes.single(),
            clash("vless", "uuid: 00000000-0000-4000-8000-000000000001\nalterid: 0").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).has("alter_id"))
        }

        for (raw in listOf("1.5", "2147483648", "true", "\"oops\"")) {
            val invalid = listOf(
                json("naive", "\"insecure_concurrency\":$raw") to "insecure_concurrency",
                json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":$raw}") to "transport.max_early_data"
            )
            for ((result, field) in invalid) {
                assertTrue("$field/$raw", result.nodes.isEmpty())
                assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
            }
            for ((type, options, field) in listOf(
                Triple("naive", "insecure-concurrency: $raw", "insecure_concurrency"),
                Triple("vless", "network: ws\nws-opts: {max-early-data: $raw}", "ws_opts.max_early_data")
            )) {
                val result = clash(type, options)
                assertTrue("$field/$raw", result.nodes.isEmpty())
                assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
            }
            for ((scheme, key) in listOf("naive+https" to "insecure_concurrency", "vless" to "ed")) {
                val query = if (key == "ed") "type=ws&" else ""
                val result = UriNodeParser.parseUriList("$scheme://fixture@proxy.test:443?$query$key=${raw.trim('"')}")
                assertTrue(result.nodes.isEmpty())
                assertEquals(mapOf("invalid_node_option:$key" to 1), result.diagnostics.reasonCounts)
            }
        }
    }

    @Test fun malformedUotOptionsDoNotEnableUotOrPickADefaultVersion() {
        for ((value, field) in listOf(
            "\"oops\"" to "udp_over_tcp", "1.5" to "udp_over_tcp", "[]" to "udp_over_tcp",
            "{\"enabled\":\"maybe\"}" to "udp_over_tcp.enabled",
            "{\"version\":1.5}" to "udp_over_tcp.version",
            "{\"version\":2147483648}" to "udp_over_tcp.version",
            "{\"version\":-1}" to "udp_over_tcp.version"
        )) {
            val result = json("socks", "\"udp_over_tcp\":$value")
            val yaml = clash("socks5", "udp-over-tcp: $value")
            assertTrue(value, result.nodes.isEmpty())
            assertTrue(value, yaml.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
            assertEquals(mapOf("invalid_node_option:$field" to 1), yaml.diagnostics.reasonCounts)
        }
        for (value in listOf("oops", "1.5", "2147483648")) {
            val result = UriNodeParser.parseUriList("socks5://fixture@proxy.test:1080?uot=$value")
            assertTrue(value, result.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:udp_over_tcp" to 1), result.diagnostics.reasonCounts)
        }
        val conflict = clash("socks5", "udp-over-tcp: {version: 1}\nudp-over-tcp-version: 2")
        assertTrue(conflict.nodes.isEmpty())
        assertEquals(mapOf("invalid_node_option:udp_over_tcp.version" to 1), conflict.diagnostics.reasonCounts)
    }

    @Test fun supportedUotValuesAndClashExplicitOptInSurviveGeneration() {
        for (version in listOf(1, 2)) {
            for (enabled in listOf(true, false)) {
                val nodes = listOf(
                    json("socks", "\"udp_over_tcp\":{\"enabled\":$enabled,\"version\":$version}").nodes.single(),
                    clash("socks5", "udp-over-tcp: $enabled\nudp-over-tcp-version: $version").nodes.single()
                )
                nodes.forEach { node ->
                    assertEquals(if (enabled) version else null, node.udpOverTcpVersion)
                    assertEquals(enabled, node.udpOverTcpEnabled)
                    if (enabled) assertEquals(version, nodeOutbound(node).getJSONObject("udp_over_tcp").getInt("version"))
                    else assertFalse(nodeOutbound(node).getBoolean("udp_over_tcp"))
                }
            }
            val disabled = clash("socks5", "udp-over-tcp-version: $version").nodes.single()
            assertFalse(nodeOutbound(disabled).has("udp_over_tcp"))
        }
        val params = ImportedNodeOptions.read(ProxyType.SOCKS, mapOf("uot" to "true", "udp-over-tcp-version" to "1"), ImportedNodeOptions.Format.URI)
        val uriNode = params.applyTo(ProxyNode(name = "uri", type = ProxyType.SOCKS, server = "proxy.test", port = 1080))
        assertEquals(1, nodeOutbound(uriNode).getJSONObject("udp_over_tcp").getInt("version"))
    }

    @Test fun unusedUotSettingsDoNotEnableItOrInvalidateNodes() {
        for (node in listOf(
            json("vmess", "\"udp_over_tcp\":true").nodes.single(),
            json("socks", "\"udp_over_tcp\":{\"unused\":1}").nodes.single(),
            clash("socks5", "udp-over-tcp-version: invalid").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).has("udp_over_tcp"))
        }
        for (node in listOf(
            json("socks", "\"udp_over_tcp\":{\"enabled\":false,\"version\":-1}").nodes.single(),
            clash("socks5", "udp-over-tcp: false\nudp-over-tcp-version: invalid").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).getBoolean("udp_over_tcp"))
        }
    }

    @Test fun unsupportedSocksVersionsAreRejectedAtImportAndPluginNamesReachNativeValidation() {
        for (version in listOf("4", "4a")) {
            val jsonBatch = json("socks", "\"version\":\"$version\"")
            val clashBatch = clash("socks", "version: '$version'")
            val uriBatch = UriNodeParser.parseUriList("socks5://proxy.test:1080?version=$version")
            assertTrue(version, jsonBatch.nodes.isEmpty())
            assertTrue(version, clashBatch.nodes.isEmpty())
            assertTrue(version, uriBatch.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:version" to 1), jsonBatch.diagnostics.reasonCounts)
            assertEquals(mapOf("invalid_node_option:version" to 1), clashBatch.diagnostics.reasonCounts)
            assertEquals(mapOf("invalid_node_option:version" to 1), uriBatch.diagnostics.reasonCounts)
        }
        for (node in listOf(
            json("socks", "\"version\":\"5\"").nodes.single(),
            clash("socks", "version: 5").nodes.single(),
            ImportedNodeOptions.read(
                ProxyType.SOCKS,
                UriNodeParser.parseUriParams("version=5"),
                ImportedNodeOptions.Format.URI
            ).applyTo(ProxyNode(name = "uri", type = ProxyType.SOCKS, server = "proxy.test", port = 1080))
        )) {
            assertFalse(nodeOutbound(node).has("version"))
        }
        for (node in listOf(
            json("ss", "\"plugin\":\"shadow-tls\"").nodes.single(),
            clash("ss", "plugin: shadow-tls").nodes.single()
        )) assertEquals("shadow-tls", nodeOutbound(node).getString("plugin"))
    }

    @Test fun unusedTransportFieldsDoNotChangeTheGeneratedTransport() {
        val ws = clash("vless", "ws-opts: {path: /ws, max-early-data: 1024}").nodes.single()
        assertEquals(1024, nodeOutbound(ws).getJSONObject("transport").getInt("max_early_data"))
        val grpc = clash("vless", "network: grpc\nws-opts: {max-early-data: unused}").nodes.single()
        assertNull(grpc.wsMaxEarlyData)
        for ((transport, options) in listOf(
            "grpc" to """"path":"/custom","method":"GET","max_early_data":"unused"""",
            "httpupgrade" to """"method":"POST"""",
            "http" to """"service_name":"custom"""",
            "ws" to """"service_name":"custom""""
        )) {
            val plain = json("vless", """"transport":{"type":"$transport"}""").nodes.single()
            val extra = json("vless", """"transport":{"type":"$transport",$options}""").nodes.single()
            assertEquals(nodeOutbound(plain).toString(), nodeOutbound(extra).toString())
        }
    }
}
