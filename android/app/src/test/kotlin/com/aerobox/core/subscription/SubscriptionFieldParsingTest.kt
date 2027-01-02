package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.connectionFingerprint
import com.aerobox.data.model.effectiveTlsFingerprint
import java.io.File
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class SubscriptionFieldParsingTest {
    private val uuid = "00000000-0000-4000-8000-000000000001"

    @Test fun shareLinksReportInvalidEntriesIndividuallyAndKeepValidNodes() {
        val parsed = parse(
            """
            SS://aes-128-gcm:fixture@proxy.test:443?network=tcp&uot=2&tfo=true&interface-name=wlan0#node-one
            ss://aes-128-gcm:fixture@proxy.test:1080#node-two
            HY2://fixture@proxy.test?disable_loss_compensation=bad
            socks5://proxy.test:1080?uot=bad
            ss://aes-128-gcm:fixture@proxy.test:0
            unknown://proxy.test
            """.trimIndent()
        )
        assertEquals(listOf(443, 1080), parsed.nodes.map { it.port })
        assertEquals("tcp", parsed.nodes.first().network)
        assertEquals(true, parsed.nodes.first().udpOverTcpEnabled)
        assertEquals(true, parsed.nodes.first().tcpFastOpen)
        assertEquals("wlan0", parsed.nodes.first().bindInterface)
        assertNull(parsed.nodes.last().network)
        assertEquals(4, parsed.diagnostics.reasonCounts.values.sum())
    }

    @Test fun anytlsSessionFieldsPreserveUnitsAndExplicitZero() {
        val yaml = clash("anytls", """
            idle-session-check-interval: 45
            idle-session-timeout: 90
            min-idle-session: 0
        """).nodes.single()
        val jsonNode = json("anytls", """
            "tls": {"enabled": true},
            "idle_session_check_interval": "45s",
            "idle_session_timeout": "90s",
            "min_idle_session": 0
        """).nodes.single()
        for (node in listOf(yaml, jsonNode)) {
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
        val hexPin = "ab".repeat(32)
        val uriNode = parse(
            "anytls://fixture@proxy.example:443?sni=example.com&idle_session_check_interval=45s&idle_session_timeout=90s&min_idle_session=2&certificate_sha256=$hexPin#anytls"
        ).nodes.single()
        assertEquals("45s", uriNode.anytlsIdleSessionCheckInterval)
        assertEquals("90s", uriNode.anytlsIdleSessionTimeout)
        assertEquals(2, uriNode.anytlsMinIdleSession)
        assertEquals(hexPin, uriNode.tlsCertificateSha256)
        for (invalid in listOf("-1", "1.5", "2147483648")) {
            assertTrue("clash $invalid", clash("anytls", "min-idle-session: $invalid").nodes.isEmpty())
            assertTrue("json $invalid", json("anytls", "\"tls\":{\"enabled\":true},\"min_idle_session\": $invalid").nodes.isEmpty())
        }
        assertTrue(json("anytls", "\"tls\":{\"enabled\":true},\"idle_session_timeout\": 90").nodes.isEmpty())
    }

    @Test fun clashVmessCipherPreservesSecurityInOutbound() {
        for (cipher in listOf("aes-128-gcm", "chacha20-poly1305", "none", "zero")) {
            val node = clash("vmess", "uuid: $uuid\ncipher: $cipher").nodes.single()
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
            assertTrue(rate, result.diagnostics.reasonCounts.isNotEmpty())
        }
        for (rate in listOf("1.5", "-1", "2147483648")) {
            val result = json("hysteria2", "\"tls\":{\"enabled\":true},\"up_mbps\": $rate")
            assertTrue(rate, result.nodes.isEmpty())
            assertTrue(rate, result.diagnostics.reasonCounts.isNotEmpty())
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
        val fixtures = File(requireNotNull(System.getProperty("aerobox.rustFixtures")))
        fun pemLines(file: String, label: String): String {
            val encoded = Base64.getMimeEncoder(64, byteArrayOf(10))
                .encodeToString(File(fixtures, file).readBytes())
            return "-----BEGIN $label-----\n$encoded\n-----END $label-----"
        }
        val certPem = pemLines("ecdsa-cert.der", "CERTIFICATE")
        val keyPem = pemLines("ecdsa-key.der", "PRIVATE KEY")
        val pin = List(32) { "ab" }.joinToString(":")
        val node = clash(
            "anytls",
            "fingerprint: '$pin'\n" +
                "client-fingerprint: chrome\n" +
                "certificate: |\n" + certPem.prependIndent("  ") + "\n" +
                "private-key: |\n" + keyPem.prependIndent("  ")
        ).nodes.single()
        val chainPin = Base64.getEncoder().encodeToString(ByteArray(32) { 0xab.toByte() })
        assertEquals(chainPin, node.tlsCertificateChainSha256)
        assertNull(node.tlsCertificateSha256)
        assertEquals("chrome", node.fingerprint)
        assertNull(node.tlsCertificate)
        assertNull(node.tlsCertificatePublicKeySha256)
        assertTrue(node.tlsClientCertificate!!.contains("BEGIN CERTIFICATE"))
        assertTrue(node.tlsClientKey!!.contains("BEGIN PRIVATE KEY"))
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
            uuid: $uuid
            smux:
              enabled: true
              protocol: yamux
              max-connections: 2
              min-streams: 4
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
        assertTrue(mux.getBoolean("padding"))
        assertEquals(10, mux.getJSONObject("brutal").getInt("up_mbps"))
        assertEquals(20, mux.getJSONObject("brutal").getInt("down_mbps"))
    }

    @Test fun clashCertificatePinListsReachTheOutboundAndSurviveReimport() {
        val first = "ab".repeat(32)
        val second = List(32) { "cd" }.joinToString(":")
        for (fields in listOf(
            "certificate-sha256: ['$first', '$second']",
            "certificate_sha256: ['$first', '$second']"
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
        for (fields in listOf(
            "certificate-sha256: true",
            "certificate-sha256: ['$first', 123]",
            "certificate-sha256: ['$first', '']",
            "fingerprint: chrome"
        )) {
            assertTrue(fields, clash("anytls", fields).nodes.isEmpty())
        }
        assertTrue(clash("anytls", "fingerprint: '$first'\ncertificate-sha256: '$second'").nodes.isEmpty())
    }

    @Test fun multiplexNumbersRejectUnrepresentableAndNegativeInput() {
        for (field in listOf("max_connections", "min_streams", "max_streams", "brutal.up_mbps", "brutal.down_mbps")) {
            fun inputs(raw: String): Pair<ParsedSubscription, ParsedSubscription> {
                val inner = field.substringAfter('.')
                val jsonOptions = if (field.startsWith("brutal.")) {
                    val other = if (inner == "up_mbps") "down_mbps" else "up_mbps"
                    """"brutal":{"enabled":true,"$inner":$raw,"$other":10}"""
                } else """"$field":$raw"""
                val yamlOptions = if (field.startsWith("brutal.")) {
                    val other = if (inner == "up_mbps") "down-mbps" else "up-mbps"
                    "brutal-opts: {enabled: true, ${inner.replace('_', '-')}: $raw, $other: 10}"
                } else "${field.replace('_', '-')}: $raw"
                return clash("vless", "uuid: $uuid\nsmux: {enabled: true, $yamlOptions}") to
                    json("vless", "\"uuid\":\"$uuid\",\"multiplex\":{\"enabled\":true,$jsonOptions}")
            }
            for (raw in listOf("-1", "1.5", "2147483648", "true", "\"oops\"")) {
                val (yaml, jsonRes) = inputs(raw)
                assertTrue("yaml $field/$raw", yaml.nodes.isEmpty())
                assertTrue("json $field/$raw", jsonRes.nodes.isEmpty())
            }
        }
    }

    @Test fun jsonArrayHostsAndAlpnDoNotBecomeJsonText() {
        val node = json("vless", """
            "uuid": "$uuid",
            "tls": {"enabled": true, "alpn": ["h2", "http/1.1"]},
            "transport": {"type": "http", "host": ["a.example", "b.example"], "path": "/test"}
        """).nodes.single()
        assertEquals("a.example,b.example", node.transportHost)
        assertEquals("h2,http/1.1", node.alpn)
        val exported = nodeOutbound(node)
        assertEquals("a.example", exported.getJSONObject("transport").getJSONArray("host").getString(0))
        assertEquals("b.example", exported.getJSONObject("transport").getJSONArray("host").getString(1))
        assertEquals("http/1.1", exported.getJSONObject("tls").getJSONArray("alpn").getString(1))
        val ws = json("vless", """
            "uuid": "$uuid",
            "transport": {"type": "ws", "headers": {"host": ["ws.example"]},
              "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
        """).nodes.single()
        assertEquals("ws.example", ws.transportHost)
        assertEquals(2048, ws.wsMaxEarlyData)
        assertEquals("Sec-WebSocket-Protocol", ws.wsEarlyDataHeaderName)
    }

    @Test fun explicitDetoursCannotBecomeDirectConnections() {
        assertTrue(clash("hysteria2", "detour: other-proxy").nodes.isEmpty())
        assertTrue(json("anytls", "\"tls\":{\"enabled\":true},\"detour\":\"other-proxy\"").nodes.isEmpty())
        assertTrue(parse("vless://$uuid@proxy.test:443?detour=other-proxy").nodes.isEmpty())
        assertEquals(1, json("vless", "\"uuid\":\"$uuid\",\"encryption\":\"none\"").nodes.size)
        assertEquals(1, json("vless", "\"uuid\":\"$uuid\",\"detour\":\"\"").nodes.size)
        assertEquals(1, clash("tuic", "uuid: $uuid\ncongestion-controller: bbr").nodes.size)
        assertEquals(1, clash("naive", "username: u\nquic: true\nquic-congestion-control: bbr").nodes.size)
    }

    @Test fun clashTuicReduceRttAndHeartbeatUseTheNativeFieldsAndUnits() {
        val node = clash("tuic", "uuid: $uuid\nreduce-rtt: true\nheartbeat-interval: 30000").nodes.single()
        assertEquals(true, node.zeroRttHandshake)
        assertEquals("30000ms", node.heartbeat)
        val config = nodeOutbound(node)
        assertTrue(config.getBoolean("zero_rtt_handshake"))
        assertEquals("30000ms", config.getString("heartbeat"))
        val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
        assertEquals(node.zeroRttHandshake, restored.zeroRttHandshake)
        assertEquals(node.heartbeat, restored.heartbeat)
        assertTrue(clash("tuic", "uuid: $uuid\nheartbeat-interval: 1.5").nodes.isEmpty())
    }

    @Test fun disablingClashUdpRestrictsUserTrafficAcrossProtocols() {
        for ((type, extra) in listOf(
            "ss" to "cipher: aes-128-gcm",
            "vless" to "uuid: $uuid",
            "tuic" to "uuid: $uuid",
            "hysteria2" to "",
            "anytls" to "",
            "naive" to "username: u",
            "http" to ""
        )) {
            val node = clash(type, "$extra\nudp: false").nodes.single()
            assertEquals(type, "tcp", node.network)
            assertEquals("tcp", nodeOutbound(node).getString("network"))
            val restored = JsonNodeParser.parseJsonContent(nodeOutbound(node).toString()).nodes.single()
            assertEquals("tcp", restored.network)
            assertFalse(nodeOutbound(clash(type, "$extra\nudp: true").nodes.single()).has("network"))
        }
        assertTrue(clash("anytls", "udp: maybe").nodes.isEmpty())
    }

    @Test fun jsonCertificateHashListAndDisabledTlsExtensionsKeepTheirMeaning() {
        val pin = "ab".repeat(32)
        val otherPin = "cd".repeat(32)
        val node = json("vless", """
            "uuid": "$uuid",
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
        val yaml = clash("naive", "username: u\nextra-headers: {X-Test: [one, two]}").nodes.single()
        val jsonNode = json("naive", "\"username\":\"u\",\"tls\":{\"enabled\":true},\"extra_headers\": {\"X-Test\": [\"one\", \"two\"]}").nodes.single()
        for (node in listOf(yaml, jsonNode)) {
            val values = JSONObject(node.naiveExtraHeaders!!).getJSONArray("X-Test")
            assertEquals(2, values.length())
            assertEquals("one", values.getString(0))
            assertEquals("two", values.getString(1))
        }
    }

    @Test fun hysteria2AuthorityPortHoppingAndBase64WrappedClashWorkEndToEnd() {
        val hy2 = parse("hy2://fixture@[2001:db8::1]:443,35601-41308?sni=proxy.example#Hop").nodes.single()
        assertEquals("2001:db8::1", hy2.server)
        assertEquals(443, hy2.port)
        assertEquals("443,35601:41308", hy2.serverPorts)
        for (invalid in listOf("8443-443", "443,", "443,0", "443,65536", "x443-8443")) {
            assertTrue(invalid, parse("hy2://fixture@proxy.example:$invalid#Bad").nodes.isEmpty())
        }

        val yaml = "proxies:\n- name: b64\n  type: trojan\n  server: proxy.example\n  port: 443\n  password: fixture"
        val encodedYaml = Base64.getEncoder().encodeToString(yaml.toByteArray())
        assertEquals("b64", parse(encodedYaml).nodes.single().name)

        val sip008 = """{"version":1,"servers":[{"remarks":"sip-node","server":"proxy.example","server_port":8388,"method":"aes-128-gcm","password":"secret"}]}"""
        val sipNode = parse(sip008).nodes.single()
        assertEquals("sip-node", sipNode.name)
        assertEquals(ProxyType.SHADOWSOCKS, sipNode.type)
        assertEquals(8388, sipNode.port)
    }

    @Test fun importedBrowserNamesNormalizeToTheSameTwoProfilesAsLinux() {
        for ((source, expected) in listOf(
            "chrome" to "chrome", " CHROME " to "chrome", "firefox" to "firefox",
            "edge" to "firefox", "safari" to "firefox", "ios" to "firefox",
            "android" to "firefox", "360" to "firefox", "random" to "firefox",
            "randomized" to "firefox", "chrome_pq" to "firefox", "unknown" to "firefox"
        )) {
            val fromClash = clash("trojan", "client-fingerprint: '$source'").nodes.single()
            val fromJson = json("trojan", """"tls":{"enabled":true,"utls":{"enabled":true,"fingerprint":"$source"}}""").nodes.single()
            val fromUri = parse("trojan://fixture@proxy.example:443?fp=${java.net.URLEncoder.encode(source, "UTF-8")}#uri").nodes.single()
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
        assertEquals("firefox", parse("trojan://fixture@proxy.example:443#uri").nodes.single().effectiveTlsFingerprint())
        for ((type, extra) in listOf(
            "hysteria2" to "",
            "tuic" to "\"uuid\":\"$uuid\",",
            "naive" to "\"username\":\"u\","
        )) {
            val imported = json(type, "$extra\"tls\":{\"enabled\":true}").nodes.single()
            assertNull(imported.effectiveTlsFingerprint())
            assertFalse(nodeOutbound(imported).getJSONObject("tls").has("utls"))
        }
    }

    @Test fun tsubasaFieldsParseFromUriClashAndJson() {
        val uriBatch = parse(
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
            also: ["192.0.2.1", "[2001:db8::1]:443"]
            pq: false
            udp: false
        """).nodes.single()
        assertEquals(ProxyType.TSUBASA, fromClash.type)
        assertEquals(true, fromClash.tsubasaObfs)
        assertEquals("tls", fromClash.tsubasaObfsMode)
        assertEquals(true, fromClash.tsubasaFec)
        assertEquals(3, fromClash.tsubasaPaths)
        assertEquals("192.0.2.1,[2001:db8::1]:443", fromClash.tsubasaAlso)
        assertEquals(false, fromClash.tsubasaPq)
        assertEquals("tcp", fromClash.network)

        val fromJson = json("tsubasa", """
            "obfs": true,
            "obfs_mode": "tls",
            "fec": true,
            "paths": 2,
            "also": ["192.0.2.1:8443", "2001:db8::2"],
            "pq": true
        """).nodes.single()
        val exported = nodeOutbound(fromJson)
        assertEquals("tsubasa", exported.getString("type"))
        assertEquals("fixture", exported.getString("password"))
        assertEquals(true, exported.getBoolean("obfs"))
        assertEquals("tls", exported.getString("obfs_mode"))
        assertEquals(true, exported.getBoolean("fec"))
        assertEquals(2, exported.getInt("paths"))
        assertEquals("192.0.2.1:8443,2001:db8::2", exported.getString("also"))
        assertEquals(true, exported.getBoolean("pq"))
        assertFalse(exported.has("tls"))

        val quicUri = parse(
            "tsubasa://secret@proxy.example:443?look=quic&sni=www.bing.com&hop=10m&paths=2&also=192.0.2.1:443&ports=443,8443#Tsubasa%20QUIC"
        ).nodes.single()
        assertEquals("quic", quicUri.tsubasaLook)
        assertEquals("www.bing.com", quicUri.sni)
        assertEquals("10m", quicUri.tsubasaHop)
        assertEquals("192.0.2.1:443", quicUri.tsubasaAlso)
        assertEquals("443,8443", quicUri.tsubasaPorts)
        assertNotEquals(quicUri.connectionFingerprint(), quicUri.copy(tsubasaAlso = null).connectionFingerprint())
        assertNotEquals(quicUri.connectionFingerprint(), quicUri.copy(tsubasaPorts = null).connectionFingerprint())
        val quicOut = nodeOutbound(quicUri)
        assertEquals("quic", quicOut.getString("look"))
        assertEquals("www.bing.com", quicOut.getString("sni"))
        assertEquals("10m", quicOut.getString("hop"))
        assertEquals("192.0.2.1:443", quicOut.getString("also"))
        assertEquals("443,8443", quicOut.getString("ports"))
        assertFalse(quicOut.has("tls"))

        val pqVerify = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(1952) { 7 })
        val realityPq = parse(
            "vless://$uuid@proxy.example:443?security=reality&sni=example.com&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk&sid=ab&pqv=$pqVerify#RealityPQ"
        ).nodes.single()
        assertEquals(pqVerify, realityPq.mldsa65Verify)
        assertNotEquals(realityPq.connectionFingerprint(), realityPq.copy(mldsa65Verify = null).connectionFingerprint())
        assertEquals(pqVerify, nodeOutbound(realityPq).getJSONObject("tls").getJSONObject("reality").getString("mldsa65_verify"))

        val officialTls = parse(
            "tsubasa://secret@proxy.example:443?obfs=tls#Main"
        ).nodes.single()
        assertEquals(true, officialTls.tsubasaObfs)
        assertEquals("tls", officialTls.tsubasaObfsMode)

        val officialNone = parse(
            "tsubasa://secret@proxy.example:443?transport=udp&obfs=none#Plain"
        ).nodes.single()
        assertEquals(false, officialNone.tsubasaObfs)
    }

    @Test fun repeatedRejectionsAndDuplicateNodesAreCountedIndependently() {
        val parsed = parse(
            """
            ss://aes-128-gcm:fixture@proxy.test:443#Tokyo-01
            ss://aes-128-gcm:fixture@proxy.test:443#Tokyo-01
            ss://aes-128-gcm:fixture@proxy.test:0
            ss://aes-128-gcm:fixture@proxy.test:0
            """.trimIndent()
        )
        assertEquals(listOf("Tokyo-01"), parsed.nodes.map { it.name })
        assertEquals(1, parsed.diagnostics.reasonCounts["duplicate_entry"])
        assertEquals(listOf(1, 2), parsed.diagnostics.reasonCounts.values.sorted())
    }

    @Test fun informationalNodesAreFilteredAndExtractTrafficAndExpiry() {
        val parsed = parse(
            """
            ss://aes-128-gcm:fixture@1.1.1.1:443#%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%EF%BC%9A120%20GB
            ss://aes-128-gcm:fixture@1.1.1.1:443#%E5%A5%97%E9%A4%90%E5%88%B0%E6%9C%9F%EF%BC%9A1800000000
            ss://aes-128-gcm:fixture@1.1.1.1:443#%E5%AE%98%E7%BD%91%EF%BC%9Ahttps%3A%2F%2Fexample.com
            ss://aes-128-gcm:fixture@proxy.test:443#Tokyo-01
            """.trimIndent()
        )
        assertEquals(listOf("Tokyo-01"), parsed.nodes.map { it.name })
        assertEquals(120L * 1024L * 1024L * 1024L, parsed.trafficBytes)
        assertEquals(1_800_000_000_000L, parsed.expireTimestamp)
        assertEquals(3, parsed.diagnostics.reasonCounts["informational_entry"])
    }

    private fun parse(content: String): ParsedSubscription =
        runBlocking { SubscriptionParser.parseSubscriptionContent(content) }

    private fun clash(type: String, fields: String): ParsedSubscription = parse(
        "proxies:\n- name: test\n  type: $type\n  server: proxy.example\n  port: 443\n" +
            (if (type !in setOf("vless", "vmess")) "  password: fixture\n" else "") +
            fields.trimIndent().prependIndent("  ")
    )

    private fun json(type: String, fields: String): ParsedSubscription = parse(
        """{"type":"$type","tag":"test","server":"proxy.example","server_port":443""" +
            (if (type !in setOf("vless", "vmess")) ""","password":"fixture"""" else "") +
            """,$fields}"""
    )
}
