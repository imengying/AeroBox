package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import com.aerobox.data.model.effectiveTlsFingerprint
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SubscriptionFieldParsingTest {
    @Test fun shareLinksReuseQueryOptionsAndReportInvalidEntriesIndividually() {
        val batch = UriNodeParser.parseUriList(
            """
            SS://aes-128-gcm:fixture@proxy.test:443?network=tcp&uot=2&tcp_fast_open=bad&tfo=true&bind_interface=&interface-name=wlan0#node?network=udp
            ss://aes-128-gcm:fixture@proxy.test:1080
            HY2://fixture@proxy.test?disable_loss_compensation=bad
            socks5://proxy.test:1080?uot=bad
            ss://aes-128-gcm:fixture@proxy.test:0
            unknown://proxy.test
            """.trimIndent()
        )
        assertEquals(listOf(443, 1080), batch.nodes.map { it.port })
        assertEquals("tcp", batch.nodes.first().network)
        assertEquals(2, batch.nodes.first().udpOverTcpVersion)
        assertEquals(true, batch.nodes.first().tcpFastOpen)
        assertEquals("wlan0", batch.nodes.first().bindInterface)
        assertNull(batch.nodes.last().network)
        assertEquals(mapOf(
            "invalid_node_option:disable_loss_compensation" to 1,
            "invalid_node_option:udp_over_tcp" to 1,
            "invalid_or_unsupported_shadowsocks_uri" to 1,
            "unsupported_uri_scheme" to 1
        ), batch.diagnostics.reasonCounts)
        assertEquals(
            mapOf("value" to "a=b==", "empty" to "", "flag" to ""),
            UriNodeParser.parseUriParams("value=a=b==&empty=&flag")
        )
    }

    @Test fun uriTransportUsesGrpcPathAsServiceNameAndPreservesTlsOptions() {
        val node = ProxyNode(name = "uri", type = ProxyType.TROJAN, server = "proxy.test", port = 443, tls = true)
        val params = UriNodeParser.parseUriParams(
            "authority=example.test&path=service&certificate-path=ca.pem&ech-enabled=true&ech_config=fixture"
        )
        with(UriNodeParser) {
            val grpc = node.copy(transportType = "grpc").withUriTransportOptions(params).withUriTlsOptions(params)
            assertEquals("example.test", grpc.transportHost)
            assertNull(grpc.transportPath)
            assertEquals("service", grpc.transportServiceName)
            assertEquals("ca.pem", grpc.tlsCertificatePath)
            assertEquals(true, grpc.echEnabled)
            assertEquals("fixture", grpc.echConfig)
            val ws = node.copy(transportType = "ws").withUriTransportOptions(params)
            assertEquals("service", ws.transportPath)
            assertNull(ws.transportServiceName)
        }
    }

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
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
            assertEquals(node.anytlsIdleSessionCheckInterval, restored.anytlsIdleSessionCheckInterval)
            assertEquals(node.anytlsIdleSessionTimeout, restored.anytlsIdleSessionTimeout)
            assertEquals(node.anytlsMinIdleSession, restored.anytlsMinIdleSession)
        }
        val absent = clash("anytls", "").nodes.single()
        assertNull(absent.anytlsIdleSessionCheckInterval)
        assertNull(absent.anytlsIdleSessionTimeout)
        assertNull(absent.anytlsMinIdleSession)
        val uriParams = UriNodeParser.parseUriParams(
            "sni=example.com&idle_session_check_interval=45s&idle_session_timeout=90s&min_idle_session=2&certificate_sha256=ab:cd"
        )
        val uriNode = with(UriNodeParser) {
            absent.withUriAnyTlsOptions(uriParams).withUriTlsOptions(uriParams)
        }
        assertEquals("45s", uriNode.anytlsIdleSessionCheckInterval)
        assertEquals("90s", uriNode.anytlsIdleSessionTimeout)
        assertEquals(2, uriNode.anytlsMinIdleSession)
        assertEquals("ab:cd", uriNode.tlsCertificateSha256)
        for (invalid in listOf("-1", "1.5", "2147483648")) {
            assertEquals(mapOf("invalid_clash_min_idle_session" to 1),
                clash("anytls", "min-idle-session: $invalid").diagnostics.reasonCounts)
            assertEquals(mapOf("invalid_json_min_idle_session" to 1),
                json("anytls", "\"min_idle_session\": $invalid").diagnostics.reasonCounts)
        }
        assertEquals(mapOf("invalid_json_idle_session_timeout" to 1),
            json("anytls", "\"idle_session_timeout\": 90").diagnostics.reasonCounts)
    }

    @Test fun clashVmessCipherPreservesSecurityInOutbound() {
        for (cipher in listOf("aes-128-gcm", "chacha20-poly1305", "none", "zero")) {
            val node = clash("vmess", "cipher: $cipher").nodes.single()
            assertEquals(cipher, node.security)
            assertNull(node.method)
            assertEquals(cipher, nodeOutbound(node).getString("security"))
        }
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
        val exported = nodeOutbound(node)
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
            val ech = nodeOutbound(node).getJSONObject("tls").getJSONObject("ech")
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
        val chainPin = Base64.getEncoder().encodeToString(ByteArray(32) { 0xab.toByte() })
        assertEquals(chainPin, node.tlsCertificateChainSha256)
        assertNull(node.tlsCertificateSha256)
        assertEquals("chrome", node.fingerprint)
        assertNull(node.tlsCertificate)
        assertNull(node.tlsCertificatePublicKeySha256)
        assertTrue(node.tlsClientCertificate!!.contains("fixture-certificate"))
        assertTrue(node.tlsClientKey!!.contains("fixture-key"))
        val tls = nodeOutbound(node).getJSONObject("tls")
        assertEquals(chainPin, tls.getString("certificate_chain_sha256"))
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
        assertEquals(1, nodeOutbound(ss).getJSONObject("udp_over_tcp").getInt("version"))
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
        val mux = nodeOutbound(vless).getJSONObject("multiplex")
        assertEquals("yamux", mux.getString("protocol"))
        assertEquals(2, mux.getInt("max_connections"))
        assertEquals(4, mux.getInt("min_streams"))
        assertEquals(8, mux.getInt("max_streams"))
        assertTrue(mux.getBoolean("padding"))
        assertEquals(10, mux.getJSONObject("brutal").getInt("up_mbps"))
        assertEquals(20, mux.getJSONObject("brutal").getInt("down_mbps"))
    }

    @Test fun clashCertificatePinListsReachTheOutboundAndSurviveReimport() {
        val first = "ab".repeat(32)
        val second = List(32) { "cd" }.joinToString(":")
        for (fields in listOf(
            "certificate-sha256: ['$first', '$second']",
            "certificate_sha256: ['$first', '$second']",
            "tls: {certificate-sha256: ['$first', '$second']}"
        )) {
            val node = clash("anytls", "$fields\nclient-fingerprint: chrome").nodes.single()
            assertEquals("$first,$second", node.tlsCertificateSha256)
            assertEquals("chrome", node.fingerprint)
            val pins = nodeOutbound(node).getJSONObject("tls").getJSONArray("certificate_sha256")
            assertEquals(listOf(first, second), (0 until pins.length()).map(pins::getString))
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
            assertEquals(node.tlsCertificateSha256, restored.tlsCertificateSha256)
            assertEquals(node.fingerprint, restored.fingerprint)
        }
        assertEquals(first, clash("anytls", "certificate-sha256: '$first'").nodes.single().tlsCertificateSha256)
        for (fields in listOf("certificate-sha256: true", "certificate-sha256: ['$first', 123]",
            "certificate-sha256: ['$first', '']", "fingerprint: chrome")) {
            val result = clash("anytls", fields)
            assertTrue(fields, result.nodes.isEmpty())
            assertEquals(mapOf("invalid_clash_certificate_pins" to 1), result.diagnostics.reasonCounts)
        }
        val conflict = clash("anytls", "fingerprint: '$first'\ncertificate-sha256: '$second'")
        assertTrue(conflict.nodes.isEmpty())
        assertEquals(mapOf("conflicting_clash_certificate_pins" to 1), conflict.diagnostics.reasonCounts)
    }

    @Test fun multiplexNumbersKeepExplicitValuesAndRejectUnrepresentableInput() {
        for (field in listOf("max_connections", "min_streams", "max_streams", "brutal.up_mbps", "brutal.down_mbps")) {
            fun inputs(raw: String): Pair<ClashParser.ClashParseResult, NodeParseBatch> {
                val inner = field.substringAfter('.')
                val jsonOptions = if (field.startsWith("brutal.")) "\"brutal\":{\"enabled\":true,\"$inner\":$raw}"
                    else "\"$field\":$raw"
                val yamlOptions = if (field.startsWith("brutal.")) "brutal-opts: {enabled: true, ${inner.replace('_', '-')}: $raw}"
                    else "${field.replace('_', '-')}: $raw"
                return clash("vless", "smux: {enabled: true, $yamlOptions}") to
                    json("vless", "\"multiplex\":{\"enabled\":true,$jsonOptions}")
            }
            for (number in listOf(-1, 0, 8)) {
                val (yaml, json) = inputs(number.toString())
                for (node in yaml.nodes + json.nodes) {
                    val mux = nodeOutbound(node).getJSONObject("multiplex")
                    val options = if (field.startsWith("brutal.")) mux.getJSONObject("brutal") else mux
                    assertEquals(field, number, options.getInt(field.substringAfter('.')))
                }
                assertEquals(1, yaml.nodes.size)
                assertEquals(1, json.nodes.size)
            }
            for (raw in listOf("1.5", "2147483648", "true", "\"oops\"")) {
                val (yaml, json) = inputs(raw)
                assertTrue("$field/$raw", yaml.nodes.isEmpty())
                assertTrue("$field/$raw", json.nodes.isEmpty())
                assertEquals(mapOf("invalid_multiplex_number:$field" to 1), yaml.diagnostics.reasonCounts)
                assertEquals(mapOf("invalid_multiplex_number:$field" to 1), json.diagnostics.reasonCounts)
            }
        }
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
        val exported = nodeOutbound(node)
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

    @Test fun serverOnlyOptionsAreIgnoredAndExplicitDetoursCannotBecomeDirectConnections() {
        val expected = mapOf("invalid_node_option:detour" to 1)
        assertEquals(expected, clash("hysteria2", "detour: other-proxy").diagnostics.reasonCounts)
        assertEquals(expected, json("anytls", "\"detour\":\"other-proxy\"").diagnostics.reasonCounts)
        assertEquals(expected, UriNodeParser.parseUriList("vless://fixture@proxy.test:443?detour=other-proxy").diagnostics.reasonCounts)
        for (node in listOf(
            json("vless", "\"decryption\":\"none\"").nodes.single(),
            clash("vless", "decryption: none").nodes.single()
        )) {
            assertFalse(nodeOutbound(node).has("decryption"))
        }
        assertEquals(1, json("vless", "\"encryption\":\"none\"").nodes.size)
        assertEquals(1, json("vless", "\"detour\":\"\"").nodes.size)
        assertEquals(1, clash("tuic", "congestion-controller: bbr").nodes.size)
        assertEquals(1, clash("naive", "quic-congestion-control: bbr").nodes.size)
    }

    @Test fun clashTuicReduceRttAndHeartbeatUseTheNativeFieldsAndUnits() {
        val node = clash("tuic", "reduce-rtt: true\nheartbeat-interval: 30000").nodes.single()
        assertEquals(true, node.zeroRttHandshake)
        assertEquals("30000ms", node.heartbeat)
        val config = nodeOutbound(node)
        assertTrue(config.getBoolean("zero_rtt_handshake"))
        assertEquals("30000ms", config.getString("heartbeat"))
        val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
        assertEquals(node.zeroRttHandshake, restored.zeroRttHandshake)
        assertEquals(node.heartbeat, restored.heartbeat)
        assertEquals(mapOf("invalid_clash_heartbeat_interval" to 1),
            clash("tuic", "heartbeat-interval: 1.5").diagnostics.reasonCounts)
    }

    @Test fun disablingClashUdpRestrictsUserTrafficAcrossProtocols() {
        for (type in listOf("ss", "vless", "tuic", "hysteria2", "anytls", "naive", "http")) {
            val node = clash(type, "udp: false").nodes.single()
            assertEquals(type, "tcp", node.network)
            assertEquals("tcp", nodeOutbound(node).getString("network"))
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
            assertEquals("tcp", restored.network)
            assertFalse(nodeOutbound(clash(type, "udp: true").nodes.single()).has("network"))
        }
        assertEquals(mapOf("invalid_clash_udp" to 1), clash("anytls", "udp: maybe").diagnostics.reasonCounts)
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
        assertEquals("", node.fingerprint)
        assertNull(node.publicKey)
        assertNull(node.shortId)
        val tls = nodeOutbound(node).getJSONObject("tls")
        assertFalse(tls.getJSONObject("utls").getBoolean("enabled"))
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

    @Test fun importedBrowserNamesNormalizeToTheSameTwoProfilesAsLinux() {
        val uriNode = ProxyNode(name = "uri", type = ProxyType.TROJAN,
            server = "proxy.example", port = 443, password = "fixture", tls = true)
        for ((source, expected) in listOf(
            "chrome" to "chrome", " CHROME " to "chrome", "firefox" to "firefox",
            "edge" to "firefox", "safari" to "firefox", "ios" to "firefox",
            "android" to "firefox", "360" to "firefox", "random" to "firefox",
            "randomized" to "firefox", "chrome_pq" to "firefox", "unknown" to "firefox"
        )) {
            val fromClash = clash("trojan", "client-fingerprint: '$source'").nodes.single()
            val fromJson = json("trojan", """"tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"$source"}}""").nodes.single()
            val fromUri = with(UriNodeParser) { uriNode.withUriTlsOptions(mapOf("fp" to source)) }
            for (node in listOf(fromClash, fromJson, fromUri)) {
                assertEquals(source, expected, node.fingerprint)
                assertEquals(expected, nodeOutbound(node).getJSONObject("tls").getJSONObject("utls").getString("fingerprint"))
            }
        }
        for ((utls, expected) in listOf(
            "" to "firefox", ",\"utls\":{}" to "firefox",
            ",\"utls\":{\"enabled\":true}" to "firefox",
            ",\"utls\":{\"fingerprint\":\"chrome\"}" to "chrome",
            ",\"utls\":{\"enabled\":false,\"fingerprint\":\"edge\"}" to null
        )) {
            val imported = json("trojan", "\"tls\":{\"enabled\":true$utls}").nodes.single()
            assertEquals(expected, imported.effectiveTlsFingerprint())
            val exported = nodeOutbound(imported).getJSONObject("tls").getJSONObject("utls")
            assertEquals(expected != null, exported.getBoolean("enabled"))
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(imported).toString()).nodes.single()
            assertEquals(expected, restored.effectiveTlsFingerprint())
            if (expected == null) assertEquals("", restored.fingerprint)
        }
        assertEquals("firefox", clash("trojan", "").nodes.single().effectiveTlsFingerprint())
        assertEquals("firefox", with(UriNodeParser) { uriNode.withUriTlsOptions(emptyMap()) }.effectiveTlsFingerprint())
        assertEquals("", with(UriNodeParser) { uriNode.copy(fingerprint = "").withUriTlsOptions(emptyMap()) }.fingerprint)
        for (type in listOf("hysteria2", "tuic", "naive")) {
            val imported = json(type, "\"tls\":{\"enabled\":true}").nodes.single()
            assertNull(imported.effectiveTlsFingerprint())
            assertFalse(nodeOutbound(imported).getJSONObject("tls").has("utls"))
        }
    }

    @Test fun tsubasaFieldsParseFromUriClashAndJson() {
        val uriBatch = UriNodeParser.parseUriList(
            "tsubasa://my%3Apass@proxy.example:8443?obfs=1&obfs_mode=plain&fec=true&paths=4&pq=0#Tsubasa%20Node"
        )
        assertTrue(uriBatch.diagnostics.reasonCounts.isEmpty())
        val fromUri = uriBatch.nodes.single()
        assertEquals(ProxyType.TSUBASA, fromUri.type)
        assertEquals("Tsubasa Node", fromUri.name)
        assertEquals("proxy.example", fromUri.server)
        assertEquals(8443, fromUri.port)
        assertEquals("my:pass", fromUri.password)
        assertEquals(true, fromUri.tsubasaObfs)
        assertEquals("plain", fromUri.tsubasaObfsMode)
        assertEquals(true, fromUri.tsubasaFec)
        assertEquals(4, fromUri.tsubasaPaths)
        assertEquals(false, fromUri.tsubasaPq)
        assertFalse(fromUri.tls)

        val fromClash = clash("tsubasa", """
            obfs: true
            obfs-mode: tls
            fec: true
            paths: 3
            pq: false
            udp: false
        """).nodes.single()
        assertEquals(ProxyType.TSUBASA, fromClash.type)
        assertEquals(true, fromClash.tsubasaObfs)
        assertEquals("tls", fromClash.tsubasaObfsMode)
        assertEquals(true, fromClash.tsubasaFec)
        assertEquals(3, fromClash.tsubasaPaths)
        assertEquals(false, fromClash.tsubasaPq)
        assertEquals("tcp", fromClash.network)

        val fromJson = json("tsubasa", """
            "obfs": true,
            "obfs_mode": "tls",
            "fec": true,
            "paths": 2,
            "pq": true
        """).nodes.single()
        val exported = nodeOutbound(fromJson)
        assertEquals("tsubasa", exported.getString("type"))
        assertEquals("fixture", exported.getString("password"))
        assertEquals(true, exported.getBoolean("obfs"))
        assertEquals("tls", exported.getString("obfs_mode"))
        assertEquals(true, exported.getBoolean("fec"))
        assertEquals(2, exported.getInt("paths"))
        assertEquals(true, exported.getBoolean("pq"))
        assertFalse(exported.has("tls"))

        val quicUri = UriNodeParser.parseUriList(
            "tsubasa://secret@proxy.example:443?look=quic&sni=www.bing.com&hop=10m&paths=2#Tsubasa%20QUIC"
        ).nodes.single()
        assertEquals("quic", quicUri.tsubasaLook)
        assertEquals("www.bing.com", quicUri.sni)
        assertEquals("10m", quicUri.tsubasaHop)
        val quicOut = nodeOutbound(quicUri)
        assertEquals("quic", quicOut.getString("look"))
        assertEquals("www.bing.com", quicOut.getString("sni"))
        assertEquals("10m", quicOut.getString("hop"))
        assertFalse(quicOut.has("tls"))
    }

    private fun clash(type: String, fields: String): ClashParser.ClashParseResult =
        requireNotNull(ClashParser.parseClashYaml(
            "proxies:\n- name: test\n  type: $type\n  server: proxy.example\n  port: 443\n  password: fixture\n" +
                fields.trimIndent().prependIndent("  ")
        ))

    private fun json(type: String, fields: String): NodeParseBatch = JsonNodeParser.parseJsonContent(
        """{"type":"$type","tag":"test","server":"proxy.example","server_port":443,"password":"fixture",$fields}"""
    )

}
