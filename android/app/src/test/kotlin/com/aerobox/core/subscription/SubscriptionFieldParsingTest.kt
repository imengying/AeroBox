package com.aerobox.core.subscription

import com.aerobox.core.config.ConfigGenerator
import com.aerobox.data.model.ProxyNode
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SubscriptionFieldParsingTest {
    @Test fun anytlsSessionFieldsPreserveUnitsAndExplicitZero() {
        val yaml = clash("anytls", """
            idle-session-check-interval: 45
            idle-session-timeout: 90
            min-idle-session: 0
        """).nodes.single()
        val json = json("anytls", """
            "idle_session_check_interval": "45s",
            "idle_session_timeout": "90s",
            "min_idle_session": 0
        """).nodes.single()
        for (node in listOf(yaml, json)) {
            assertEquals("45s", node.anytlsIdleSessionCheckInterval)
            assertEquals("90s", node.anytlsIdleSessionTimeout)
            assertEquals(0, node.anytlsMinIdleSession)
            val restored = JsonNodeParser.parseJsonContent(ConfigGenerator.exportNodes(listOf(node))).nodes.single()
            assertEquals(node.anytlsIdleSessionCheckInterval, restored.anytlsIdleSessionCheckInterval)
            assertEquals(node.anytlsIdleSessionTimeout, restored.anytlsIdleSessionTimeout)
            assertEquals(node.anytlsMinIdleSession, restored.anytlsMinIdleSession)
        }
        val absent = clash("anytls", "").nodes.single()
        assertNull(absent.anytlsIdleSessionCheckInterval)
        assertNull(absent.anytlsIdleSessionTimeout)
        assertNull(absent.anytlsMinIdleSession)
        for (invalid in listOf("-1", "1.5", "2147483648")) {
            assertEquals(mapOf("invalid_clash_min_idle_session" to 1),
                clash("anytls", "min-idle-session: $invalid").diagnostics.reasonCounts)
            assertEquals(mapOf("invalid_json_min_idle_session" to 1),
                json("anytls", "\"min_idle_session\": $invalid").diagnostics.reasonCounts)
        }
        assertEquals(mapOf("invalid_json_idle_session_timeout" to 1),
            json("anytls", "\"idle_session_timeout\": 90").diagnostics.reasonCounts)
    }

    @Test fun clashHysteriaRatesAndPortHoppingReachTheOutbound() {
        val node = clash("hysteria2", """
            ports: "35601-41308,443"
            hop-interval: 30
            up: "30 Mbps"
            down: "2 MBps"
            obfs: salamander
            obfs-password: fixture
        """).nodes.single()
        assertEquals(30, node.upMbps)
        assertEquals(16, node.downMbps)
        val exported = outbound(node)
        assertFalse(exported.has("server_port"))
        assertEquals("35601:41308", exported.getJSONArray("server_ports").getString(0))
        assertEquals("443", exported.getJSONArray("server_ports").getString(1))
        assertEquals("30s", exported.getString("hop_interval"))
        assertEquals(30, exported.getInt("up_mbps"))
        assertEquals(16, exported.getInt("down_mbps"))
        for ((rate, expected) in mapOf("40" to 40, "1 Gbps" to 1000, "2000 Kbps" to 2, "125000 Bps" to 1)) {
            assertEquals(rate, expected, clash("hysteria2", "up: '$rate'").nodes.single().upMbps)
        }
        for (rate in listOf("500 Kbps", "1.5 Mbps", "-1", "2147483648", "9999999999999999999 Tbps")) {
            val result = clash("hysteria2", "up: '$rate'")
            assertTrue(rate, result.nodes.isEmpty())
            assertEquals(mapOf("unrepresentable_clash_up_bandwidth" to 1), result.diagnostics.reasonCounts)
        }
        for (rate in listOf("1.5", "-1", "2147483648")) {
            val result = json("hysteria2", "\"up_mbps\": $rate")
            assertTrue(result.nodes.isEmpty())
            assertEquals(mapOf("unrepresentable_json_up_bandwidth" to 1), result.diagnostics.reasonCounts)
        }
    }

    @Test fun clashEchUsesEnableAndConvertsTheBase64ConfigToPem() {
        val encoded = "AEn+DQBFKwAgACABWIHUGj4u+PIggYXcR5JF0gYk3dCRioBW8uJq9H4mKAAIAAEAAQABAANAEnB1YmxpYy50bHMtZWNoLmRldgAA"
        for (enabled in listOf(true, false)) {
            val node = clash("anytls", """
                ech-opts:
                  enable: $enabled
                  config: $encoded
                  query-server-name: ech.example
            """).nodes.single()
            assertEquals(enabled, node.echEnabled)
            assertEquals("-----BEGIN ECH CONFIGS-----\n$encoded\n-----END ECH CONFIGS-----", node.echConfig)
            assertEquals("ech.example", node.echQueryServerName)
            val ech = outbound(node).getJSONObject("tls").getJSONObject("ech")
            assertEquals(enabled, ech.getBoolean("enabled"))
        }
        assertEquals(true, clash("anytls", "ech-opts: {enable: true}").nodes.single().echEnabled)
        assertEquals(false, clash("anytls", "ech-opts: {config: '$encoded'}").nodes.single().echEnabled)
    }

    @Test fun clashCertificatePinsAndClientCredentialsKeepTheirDistinctMeanings() {
        val pin = List(32) { "ab" }.joinToString(":")
        val node = clash("anytls", """
            fingerprint: '$pin'
            client-fingerprint: chrome
            certificate: |
              -----BEGIN CERTIFICATE-----
              fixture-certificate
              -----END CERTIFICATE-----
            private-key: |
              -----BEGIN PRIVATE KEY-----
              fixture-key
              -----END PRIVATE KEY-----
        """).nodes.single()
        assertEquals(pin, node.tlsCertificateSha256)
        assertEquals("chrome", node.fingerprint)
        assertNull(node.tlsCertificate)
        assertNull(node.tlsCertificatePublicKeySha256)
        assertTrue(node.tlsClientCertificate!!.contains("fixture-certificate"))
        assertTrue(node.tlsClientKey!!.contains("fixture-key"))
        val tls = outbound(node).getJSONObject("tls")
        assertEquals(pin, tls.getString("certificate_sha256"))
        assertTrue(tls.has("client_certificate"))
        assertTrue(tls.has("client_key"))
        assertFalse(tls.has("certificate"))
        val paths = clash("anytls", "certificate: /cert/client.pem\nprivate-key: /cert/client.key").nodes.single()
        assertEquals("/cert/client.pem", paths.tlsClientCertificatePath)
        assertEquals("/cert/client.key", paths.tlsClientKeyPath)
        assertNull(paths.tlsClientCertificate)
        assertNull(paths.tlsClientKey)
    }

    @Test fun clashUotVersionAndMuxOptionsArePreserved() {
        val ss = clash("ss", """
            cipher: aes-128-gcm
            udp-over-tcp: true
            udp-over-tcp-version: 1
        """).nodes.single()
        assertEquals(true, ss.udpOverTcpEnabled)
        assertEquals(1, ss.udpOverTcpVersion)
        assertEquals(1, outbound(ss).getJSONObject("udp_over_tcp").getInt("version"))
        val vless = clash("vless", """
            uuid: 11111111-2222-3333-4444-555555555555
            smux:
              enabled: true
              protocol: yamux
              max-connections: 2
              min-streams: 4
              max-streams: 8
              padding: true
              brutal-opts:
                enabled: true
                up: 10
                down: 20
        """).nodes.single()
        val mux = outbound(vless).getJSONObject("multiplex")
        assertEquals("yamux", mux.getString("protocol"))
        assertEquals(2, mux.getInt("max_connections"))
        assertEquals(4, mux.getInt("min_streams"))
        assertEquals(8, mux.getInt("max_streams"))
        assertTrue(mux.getBoolean("padding"))
        assertEquals(10, mux.getJSONObject("brutal").getInt("up_mbps"))
        assertEquals(20, mux.getJSONObject("brutal").getInt("down_mbps"))
    }

    @Test fun jsonArrayHostsAndAlpnDoNotBecomeJsonText() {
        val node = json("vless", """
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": true},
            "alpn": ["h2", "http/1.1"],
            "transport": {"type": "http", "host": ["a.example", "b.example"], "path": "/test"}
        """).nodes.single()
        assertEquals("a.example,b.example", node.transportHost)
        assertEquals("h2,http/1.1", node.alpn)
        val exported = outbound(node)
        assertEquals("a.example", exported.getJSONObject("transport").getJSONArray("host").getString(0))
        assertEquals("b.example", exported.getJSONObject("transport").getJSONArray("host").getString(1))
        assertEquals("http/1.1", exported.getJSONObject("tls").getJSONArray("alpn").getString(1))
        val ws = json("vless", """
            "transport": {"type": "ws", "headers": {"host": ["ws.example"]},
              "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
        """).nodes.single()
        assertEquals("ws.example", ws.transportHost)
        assertEquals(2048, ws.wsMaxEarlyData)
        assertEquals("Sec-WebSocket-Protocol", ws.wsEarlyDataHeaderName)
    }

    @Test fun jsonCertificateHashListAndDisabledTlsExtensionsKeepTheirMeaning() {
        val pin = "ab".repeat(32)
        val otherPin = "cd".repeat(32)
        val node = json("vless", """
            "tls": {"enabled": true, "certificate_sha256": ["$pin", "$otherPin"],
              "utls": {"enabled": false, "fingerprint": "chrome"},
              "reality": {"enabled": false, "public_key": "inactive-key", "short_id": "1234"}}
        """).nodes.single()
        assertEquals("$pin,$otherPin", node.tlsCertificateSha256)
        assertNull(node.fingerprint)
        assertNull(node.publicKey)
        assertNull(node.shortId)
        val tls = outbound(node).getJSONObject("tls")
        assertFalse(tls.has("utls"))
        assertFalse(tls.has("reality"))
        assertEquals(otherPin, tls.getJSONArray("certificate_sha256").getString(1))
    }

    @Test fun jsonPluginObjectIsSerializedAsPluginOptions() {
        val node = json("shadowsocks", """
            "method": "aes-128-gcm", "plugin": "v2ray-plugin",
            "plugin_opts": {"mode": "websocket", "host": "proxy.example"}
        """).nodes.single()
        assertEquals(setOf("mode=websocket", "host=proxy.example"), node.pluginOpts!!.split(';').toSet())
    }

    @Test fun naiveHeadersKeepAllValuesInYamlAndJson() {
        val yaml = clash("naive", "extra-headers: {X-Test: [one, two]}").nodes.single()
        val json = json("naive", "\"extra_headers\": {\"X-Test\": [\"one\", \"two\"]}").nodes.single()
        for (node in listOf(yaml, json)) {
            val values = JSONObject(node.naiveExtraHeaders!!).getJSONArray("X-Test")
            assertEquals(2, values.length())
            assertEquals("one", values.getString(0))
            assertEquals("two", values.getString(1))
        }
    }

    @Test fun tlsUriAuthoritiesSupportDefaultPortsAndHy2PortRangesWithoutAcceptingInvalidPorts() {
        for (hopping in listOf(true, false)) {
            assertEquals(443, UriNodeParser.parseTlsUriEndpoint("proxy.example", hopping)!!.port)
            assertEquals("2001:db8::1", UriNodeParser.parseTlsUriEndpoint("[2001:db8::1]:1443", hopping)!!.server)
            assertEquals(1443, UriNodeParser.parseTlsUriEndpoint("[2001:db8::1]:1443", hopping)!!.port)
            for (invalid in listOf("proxy.example:", "proxy.example:invalid", "proxy.example:0", "proxy.example:65536", "[2001:db8::1")) {
                assertNull(invalid, UriNodeParser.parseTlsUriEndpoint(invalid, hopping))
            }
        }
        val hy2 = UriNodeParser.parseTlsUriEndpoint("[2001:db8::1]:443,35601-41308", true)!!
        assertEquals("2001:db8::1", hy2.server)
        assertEquals(443, hy2.port)
        assertEquals("443,35601-41308", hy2.serverPorts)
        assertNull(UriNodeParser.parseTlsUriEndpoint("proxy.example:443,8443", false))
        for (invalid in listOf("8443-443", "443,", "443,0", "443,65536", "x443-8443")) {
            assertNull(invalid, UriNodeParser.parseTlsUriEndpoint("proxy.example:$invalid", true))
        }
    }

    private fun clash(type: String, fields: String): ClashParser.ClashParseResult =
        requireNotNull(ClashParser.parseClashYaml(
            "proxies:\n- name: test\n  type: $type\n  server: proxy.example\n  port: 443\n  password: fixture\n" +
                fields.trimIndent().prependIndent("  ")
        ))

    private fun json(type: String, fields: String): NodeParseBatch = JsonNodeParser.parseJsonContent(
        """{"type":"$type","tag":"test","server":"proxy.example","server_port":443,"password":"fixture",$fields}"""
    )

    private fun outbound(node: ProxyNode): JSONObject =
        JSONObject(ConfigGenerator.exportNodes(listOf(node))).getJSONArray("outbounds").getJSONObject(0)
}
