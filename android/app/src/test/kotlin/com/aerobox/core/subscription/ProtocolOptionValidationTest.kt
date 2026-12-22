package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class ProtocolOptionValidationTest {
    private val uuid = "00000000-0000-4000-8000-000000000001"

    private fun parse(content: String): ParsedSubscription =
        runBlocking { SubscriptionParser.parseSubscriptionContent(content) }

    private fun json(type: String, options: String): ParsedSubscription {
        val base = when (type) {
            "vless", "vmess" -> """"uuid":"$uuid""""
            "shadowsocks", "ss" -> """"method":"aes-128-gcm","password":"secret""""
            "naive", "anytls", "trojan", "hysteria2" -> """"password":"secret","tls":{"enabled":true}"""
            "socks", "http" -> """"username":"user","password":"secret""""
            else -> """"password":"secret""""
        }
        return parse("""{"type":"$type","tag":"fixture","server":"proxy.test","server_port":443,$base,$options}""")
    }

    private fun clash(type: String, options: String): ParsedSubscription {
        val base = when (type) {
            "vless", "vmess" -> "    uuid: $uuid"
            "ss", "shadowsocks" -> "    cipher: aes-128-gcm\n    password: secret"
            "socks", "socks5", "http", "https" -> "    username: user\n    password: secret"
            else -> "    password: secret"
        }
        return parse(
            "proxies:\n  - name: fixture\n    type: $type\n    server: proxy.test\n    port: 443\n$base\n" +
                options.lineSequence().joinToString("\n") { "    $it" }
        )
    }

    @Test fun invalidExplicitPortsCannotBeTruncatedOrReplacedByDefaults() {
        fun jsonPort(fields: String) = parse(
            """{"type":"naive","server":"proxy.test","tag":"test","username":"u","password":"p","tls":{"enabled":true}$fields}"""
        )
        fun clashPort(fields: String) = parse(
            "proxies:\n  - name: fixture\n    type: naive\n    server: proxy.test\n    username: u\n    password: p$fields"
        )
        for (raw in listOf("0", "-1", "65536", "1080.9", "4294968376", "true", "null", "\"1080.9\"")) {
            for (key in listOf("port", "server_port")) {
                val result = jsonPort(""","$key":$raw""")
                assertTrue("$key=$raw", result.nodes.isEmpty())
                assertTrue("$key=$raw", result.diagnostics.reasonCounts.isNotEmpty())
            }
            val clashResult = clashPort("\n    port: $raw")
            assertTrue("clash port=$raw", clashResult.nodes.isEmpty())
            assertTrue("clash port=$raw", clashResult.diagnostics.reasonCounts.isNotEmpty())
        }
        assertEquals(443, jsonPort("").nodes.single().port)
        assertEquals(443, clashPort("").nodes.single().port)
        assertEquals(65535, jsonPort(""","server_port":65535""").nodes.single().port)
        assertEquals(1, clashPort("\n    port: 1").nodes.single().port)
        assertTrue(parse("ss://aes-128-gcm:secret@[::1]:65536#bad").nodes.isEmpty())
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
            assertTrue(options, batch.diagnostics.reasonCounts.isNotEmpty())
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
        for (uri in listOf(
            "http://proxy.test:80?network=udp",
            "socks5://proxy.test:1080?type=ws",
            "vless://$uuid@proxy.test:443?type=ws&network=wrong"
        )) {
            assertTrue(uri, parse(uri).nodes.isEmpty())
        }
    }

    @Test fun protocolIntegersKeepValidValuesAndRejectInvalidOrOutOfRangeInput() {
        val naive = listOf(
            json("naive", "\"username\":\"u\",\"insecure_concurrency\":8").nodes.single(),
            clash("naive", "username: u\ninsecure-concurrency: 8").nodes.single()
        )
        val ws = listOf(
            json("vless", "\"transport\":{\"type\":\"ws\",\"path\":\"/ws\",\"headers\":{\"Host\":\"proxy.test\"},\"max_early_data\":2048}").nodes.single(),
            clash("vless", "network: ws\nws-opts: {path: /ws, headers: {Host: proxy.test}, max-early-data: 2048}").nodes.single()
        )
        naive.forEach { assertEquals(8, nodeOutbound(it).getInt("insecure_concurrency")) }
        ws.forEach { assertEquals(2048, nodeOutbound(it).getJSONObject("transport").getInt("max_early_data")) }

        // Invalid ranges (0/-1 concurrency, negative early data) are rejected at import time.
        for (badConcurrency in listOf(-1, 0)) {
            assertTrue(json("naive", "\"username\":\"u\",\"insecure_concurrency\":$badConcurrency").nodes.isEmpty())
            assertTrue(clash("naive", "username: u\ninsecure-concurrency: $badConcurrency").nodes.isEmpty())
        }
        assertTrue(json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":-1}").nodes.isEmpty())
        assertTrue(clash("vless", "network: ws\nws-opts: {max-early-data: -1}").nodes.isEmpty())

        // Legacy alterId/aid fields in Clash subscriptions are ignored cleanly.
        for (node in listOf(
            clash("vmess", "alterId: 64").nodes.single(),
            clash("vless", "alterid: 0").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).has("alter_id"))
        }

        for (raw in listOf("1.5", "2147483648", "true", "\"oops\"")) {
            assertTrue("naive/$raw", json("naive", "\"username\":\"u\",\"insecure_concurrency\":$raw").nodes.isEmpty())
            assertTrue("ws/$raw", json("vless", "\"transport\":{\"type\":\"ws\",\"max_early_data\":$raw}").nodes.isEmpty())
            assertTrue("clash naive/$raw", clash("naive", "username: u\ninsecure-concurrency: $raw").nodes.isEmpty())
            assertTrue("clash ws/$raw", clash("vless", "network: ws\nws-opts: {max-early-data: $raw}").nodes.isEmpty())
            assertTrue("uri naive/$raw", parse("naive+https://u:p@proxy.test:443?insecure_concurrency=${raw.trim('"')}").nodes.isEmpty())
            assertTrue("uri ws/$raw", parse("vless://$uuid@proxy.test:443?type=ws&ed=${raw.trim('"')}").nodes.isEmpty())
        }
    }

    @Test fun malformedUotOptionsDoNotEnableUotOrPickADefaultVersion() {
        for (value in listOf(
            "\"oops\"", "1.5", "[]",
            "{\"enabled\":\"maybe\"}",
            "{\"version\":1.5}",
            "{\"version\":2147483648}",
            "{\"version\":-1}"
        )) {
            assertTrue("json $value", json("socks", "\"udp_over_tcp\":$value").nodes.isEmpty())
            assertTrue("clash $value", clash("socks5", "udp-over-tcp: $value").nodes.isEmpty())
        }
        for (value in listOf("oops", "1.5", "2147483648")) {
            assertTrue("uri $value", parse("socks5://proxy.test:1080?uot=$value").nodes.isEmpty())
        }
        assertTrue(clash("socks5", "udp-over-tcp: {version: 1}\nudp-over-tcp-version: 2").nodes.isEmpty())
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
        val uriNode = parse("socks5://proxy.test:1080?uot=true&udp-over-tcp-version=1#uri").nodes.single()
        assertEquals(1, nodeOutbound(uriNode).getJSONObject("udp_over_tcp").getInt("version"))
    }

    @Test fun unsupportedSocksVersionsAndUnsupportedPluginsAreRejectedAtImport() {
        for (version in listOf("4", "4a")) {
            assertTrue("json $version", json("socks", "\"version\":\"$version\"").nodes.isEmpty())
            assertTrue("clash $version", clash("socks", "version: '$version'").nodes.isEmpty())
            assertTrue("uri $version", parse("socks5://proxy.test:1080?version=$version").nodes.isEmpty())
        }
        for (node in listOf(
            json("socks", "\"version\":\"5\"").nodes.single(),
            clash("socks", "version: 5").nodes.single(),
            parse("socks5://proxy.test:1080?version=5#uri").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).has("version"))
        }
        // Unsupported Shadowsocks plugins are rejected consistently at import time on both Android and Linux.
        assertTrue(json("ss", "\"plugin\":\"shadow-tls\"").nodes.isEmpty())
        assertTrue(clash("ss", "plugin: shadow-tls").nodes.isEmpty())
    }

    @Test fun unusedClashTransportFieldsDoNotChangeTheGeneratedTransport() {
        val grpc = clash("vless", "network: grpc\nws-opts: {max-early-data: unused}").nodes.single()
        assertNull(grpc.wsMaxEarlyData)
    }
}
