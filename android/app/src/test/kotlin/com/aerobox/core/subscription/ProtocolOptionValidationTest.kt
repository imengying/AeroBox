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


    @Test fun protocolIntegersKeepExplicitValuesAndRejectFractionalOrOverflowingInput() {
        for (number in listOf(-1, 0, 8)) {
            val vmess = listOf(json("vmess", "\"alter_id\":$number").nodes.single(),
                clash("vmess", "alterId: $number").nodes.single())
            val naive = listOf(json("naive", "\"insecure_concurrency\":$number").nodes.single(),
                clash("naive", "insecure-concurrency: $number").nodes.single())
            val ws = listOf(json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":$number}").nodes.single(),
                clash("vless", "network: ws\nws-opts: {max-early-data: $number}").nodes.single())
            vmess.forEach { assertEquals(number, nodeOutbound(it).getInt("alter_id")) }
            naive.forEach { assertEquals(number, nodeOutbound(it).getInt("insecure_concurrency")) }
            ws.forEach { assertEquals(number, nodeOutbound(it).getJSONObject("transport").getInt("max_early_data")) }
        }
        // VMess share links encode aid as text inside their Base64 JSON payload.
        assertEquals(8, json("vmess", "\"aid\":\"8\"").nodes.single().alterId)
        // Clash VLESS subscriptions sometimes emit alterId/alterid; VLESS ignores it.
        for (opt in listOf("alterId: 0", "alterid: 0", "alter-id: 0")) {
            val vless = clash("vless", "uuid: 00000000-0000-4000-8000-000000000001\n$opt").nodes.single()
            assertFalse(nodeOutbound(vless).has("alter_id"))
        }

        for (raw in listOf("1.5", "2147483648", "true", "\"oops\"")) {
            val invalid = listOf(
                json("vmess", "\"alter_id\":$raw") to "alter_id",
                json("naive", "\"insecure_concurrency\":$raw") to "insecure_concurrency",
                json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":$raw}") to "transport.max_early_data"
            )
            for ((result, field) in invalid) {
                assertTrue("$field/$raw", result.nodes.isEmpty())
                assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
            }
            for ((type, options, field) in listOf(
                Triple("vmess", "alterId: $raw", "alter_id"),
                Triple("naive", "insecure-concurrency: $raw", "insecure_concurrency"),
                Triple("vless", "network: ws\nws-opts: {max-early-data: $raw}", "ws_opts.max_early_data")
            )) {
                val result = clash(type, options)
                assertTrue("$field/$raw", result.nodes.isEmpty())
                assertEquals(mapOf("invalid_node_option:$field" to 1), result.diagnostics.reasonCounts)
            }
            for ((scheme, key) in listOf("naive+https" to "insecure_concurrency", "vless" to "ed")) {
                val result = UriNodeParser.parseUriList("$scheme://fixture@proxy.test:443?$key=${raw.trim('"')}")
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
            "{\"version\":-1}" to "udp_over_tcp.version",
            "{\"versoin\":1}" to "udp_over_tcp.versoin"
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
                    assertEquals(version, node.udpOverTcpVersion)
                    assertEquals(enabled, node.udpOverTcpEnabled)
                    if (enabled) assertEquals(version, nodeOutbound(node).getJSONObject("udp_over_tcp").getInt("version"))
                    else assertFalse(nodeOutbound(node).getBoolean("udp_over_tcp"))
                }
            }
            val disabled = clash("socks5", "udp-over-tcp-version: $version").nodes.single()
            assertFalse(nodeOutbound(disabled).getBoolean("udp_over_tcp"))
        }
        val params = ImportedNodeOptions.read(ProxyType.SOCKS, mapOf("uot" to "true", "udp-over-tcp-version" to "1"), ImportedNodeOptions.Format.URI)
        val uriNode = params.applyTo(ProxyNode(name = "uri", type = ProxyType.SOCKS, server = "proxy.test", port = 1080))
        assertEquals(1, nodeOutbound(uriNode).getJSONObject("udp_over_tcp").getInt("version"))
        for (options in listOf("\"udp_over_tcp\":true", "\"udp_over_tcp_version\":1")) {
            val unsupported = json("vmess", options)
            assertTrue(unsupported.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:udp_over_tcp" to 1), unsupported.diagnostics.reasonCounts)
        }
    }

    @Test fun unsupportedSocksVersionsAreNotReplacedWithSocksFive() {
        for (version in listOf("4", "4a", "5")) {
            for (node in listOf(json("socks", "\"version\":\"$version\"").nodes.single(),
                clash("socks", "version: '$version'").nodes.single())) {
                assertEquals(version, nodeOutbound(node).getString("version"))
            }
        }
    }

    @Test fun explicitInapplicableTransportFieldsAreRejectedBeforeTheyCanDisappear() {
        for ((transport, options, field) in listOf(
            Triple("grpc", "\"path\":\"/custom\"", "path"),
            Triple("grpc", "\"method\":\"GET\"", "method"),
            Triple("httpupgrade", "\"method\":\"POST\"", "method"),
            Triple("http", "\"service_name\":\"custom\"", "service_name"),
            Triple("ws", "\"service_name\":\"custom\"", "service_name")
        )) {
            val result = json("vless", "\"transport\":{\"type\":\"$transport\",$options}")
            assertTrue("$transport/$field", result.nodes.isEmpty())
            assertEquals(mapOf("invalid_node_option:transport.$field" to 1), result.diagnostics.reasonCounts)
        }
        val defaults = json("vless", "\"transport\":{\"type\":\"grpc\",\"path\":\"/\",\"method\":\"POST\"}").nodes.single()
        assertNull(defaults.transportServiceName)
        assertFalse(nodeOutbound(defaults).getJSONObject("transport").has("service_name"))
        assertEquals(1, json("vless", "\"transport\":{\"type\":\"httpupgrade\",\"method\":\"GET\"}").nodes.size)
    }
}
