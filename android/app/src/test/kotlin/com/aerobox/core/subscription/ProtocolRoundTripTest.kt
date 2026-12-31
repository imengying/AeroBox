package com.aerobox.core.subscription

import com.aerobox.core.config.nodeOutbound
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.connectionFingerprint
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized

@RunWith(Parameterized::class)
class ProtocolRoundTripTest(private val label: String, private val original: ProxyNode) {
    @Test fun generatedOutboundReimportsWithoutLosingCredentialsAndConnectionOptions() {
        val first = nodeOutbound(original).toString()
        val outbound = JSONObject(first)
        val udpOnly = original.type in setOf(ProxyType.HYSTERIA2, ProxyType.TUIC, ProxyType.TSUBASA) ||
            original.naiveProtocol == "quic" ||
            original.xhttpHttpVersion == "h3"
        for (key in listOf("tcp_multi_path", "disable_tcp_keep_alive", "tcp_keep_alive", "tcp_keep_alive_interval")) {
            assertEquals("$label $key", !udpOnly, outbound.has(key))
        }
        assertEquals(!udpOnly && original.type != ProxyType.ANYTLS, outbound.has("tcp_fast_open"))
        assertEquals("5s", outbound.getString("connect_timeout"))
        assertTrue(outbound.getBoolean("udp_fragment"))
        val restored = JsonNodeParser.parseJsonContent(first).nodes.single()
        assertEquals(original.type, restored.type)
        assertEquals(original.name, restored.name)
        assertEquals(original.server, restored.server)
        assertEquals(original.port, restored.port)
        assertEquals(original.password, restored.password)
        assertEquals(original.uuid, restored.uuid)
        assertEquals(original.username, restored.username)
        assertEquals(original.sni, restored.sni)
        assertEquals(original.transportType, restored.transportType)
        assertEquals(original.transportPath, restored.transportPath)
        assertEquals(original.xhttpMode, restored.xhttpMode)
        assertEquals(original.xhttpHttpVersion, restored.xhttpHttpVersion)
        assertEquals(original.xhttpExtra, restored.xhttpExtra)
        assertEquals(original.publicKey, restored.publicKey)
        assertEquals(original.obfsPassword, restored.obfsPassword)
        assertEquals(original.congestionControl, restored.congestionControl)
        assertEquals(original.tsubasaObfs, restored.tsubasaObfs)
        assertEquals(original.tsubasaObfsMode, restored.tsubasaObfsMode)
        assertEquals(original.tsubasaFec, restored.tsubasaFec)
        assertEquals(original.tsubasaPaths, restored.tsubasaPaths)
        assertEquals(original.tsubasaPq, restored.tsubasaPq)
        assertEquals(original.tsubasaLook, restored.tsubasaLook)
        assertEquals(original.tsubasaHop, restored.tsubasaHop)
        assertEquals(original.tsubasaAlso, restored.tsubasaAlso)
        val again = nodeOutbound(restored).toString()
        assertEquals(canonical(JSONObject(first)), canonical(JSONObject(again)))
        val twice = JsonNodeParser.parseJsonContent(again).nodes.single()
        assertEquals(restored.connectionFingerprint(), twice.connectionFingerprint())
    }

    private fun canonical(value: Any?): Any? = when (value) {
        is JSONObject -> value.keys().asSequence().sorted().associateWith { canonical(value.get(it)) }
        is JSONArray -> (0 until value.length()).map { canonical(value.get(it)) }
        else -> value
    }

    companion object {
        @JvmStatic @Parameterized.Parameters(name = "{0}")
        fun cases(): List<Array<Any>> {
            fun node(type: ProxyType) = ProxyNode(name = "节点 ${type.name}", type = type,
                server = "192.0.2.1", port = 443, connectTimeout = "5s", tcpFastOpen = true,
                tcpMultiPath = true, disableTcpKeepAlive = false, tcpKeepAlive = "30s",
                tcpKeepAliveInterval = "15s", udpFragment = true)
            val id = "11111111-2222-3333-4444-555555555555"
            val cases = listOf(
                node(ProxyType.SHADOWSOCKS).copy(password = "fixture", method = "aes-128-gcm", udpOverTcpEnabled = true, udpOverTcpVersion = 2),
                node(ProxyType.SHADOWSOCKS_2022).copy(password = "AAAAAAAAAAAAAAAAAAAAAA==", method = "2022-blake3-aes-128-gcm"),
                node(ProxyType.VMESS).copy(uuid = id, security = "auto", globalPadding = true, authenticatedLength = true,
                    tls = true, sni = "example.invalid", transportType = "ws", transportPath = "/ws", transportHost = "example.invalid"),
                node(ProxyType.VLESS).copy(uuid = id, flow = "xtls-rprx-vision", tls = true, sni = "example.invalid",
                    publicKey = "fixture-public-key", shortId = "0123456789abcdef", fingerprint = "chrome"),
                node(ProxyType.VLESS).copy(uuid = id, tls = true, sni = "example.invalid",
                    transportType = "xhttp", transportPath = "/xhttp", transportHost = "cdn.invalid",
                    transportHeaders = """{"X-Token":"fixture"}""", xhttpMode = "packet-up",
                    xhttpHttpVersion = "h2", xhttpExtra = """{"no_grpc_header":true,"x_padding_bytes":"100-500"}"""),
                node(ProxyType.TROJAN).copy(password = "fixture", tls = true, sni = "example.invalid",
                    transportType = "xhttp", transportPath = "/h3", xhttpMode = "stream-one", xhttpHttpVersion = "h3"),
                node(ProxyType.TROJAN).copy(password = "fixture", tls = true, sni = "example.invalid",
                    transportType = "grpc", transportServiceName = "test", grpcPermitWithoutStream = true),
                node(ProxyType.ANYTLS).copy(password = "fixture", tls = true, sni = "example.invalid",
                    anytlsClientMetadata = "  AeroBox 测试=Android  ", anytlsDisableReuse = true,
                    tlsHandshakeTimeout = "1.5s", tlsCertificateChainSha256 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
                node(ProxyType.HYSTERIA2).copy(password = "fixture", tls = true, sni = "example.invalid",
                    obfsType = "salamander", obfsPassword = "obfs-fixture", upMbps = 10, downMbps = 50,
                    congestionControl = "reno", hysteria2DisableLossCompensation = true,
                    serverPorts = "443,8443", hopInterval = "10s", hopIntervalMax = "30s"),
                node(ProxyType.TUIC).copy(uuid = id, password = "fixture", tls = true, sni = "example.invalid",
                    congestionControl = "bbr", udpRelayMode = "native", heartbeat = "10s"),
                node(ProxyType.TSUBASA).copy(password = "fixture-psk", tsubasaObfs = true,
                    tsubasaObfsMode = "tls", tsubasaFec = true, tsubasaPaths = 4, tsubasaPq = true, tsubasaHop = "10m"),
                node(ProxyType.TSUBASA).copy(password = "fixture-psk", tsubasaLook = "quic",
                    sni = "www.bing.com", tsubasaPaths = 2, tsubasaHop = "5m", tsubasaAlso = "[2001:db8::1]:8443"),
                node(ProxyType.SOCKS).copy(username = "fixture-user", password = "fixture"),
                node(ProxyType.HTTP).copy(username = "fixture-user", password = "fixture", tls = true, sni = "example.invalid",
                    httpVersion = 0, httpDisableVersionFallback = true, httpIdleTimeout = "1.5s", httpPingTimeout = "250ms"),
                node(ProxyType.NAIVE).copy(username = "fixture-user", password = "fixture", tls = true,
                    sni = "example.invalid", naiveProtocol = "https"),
                node(ProxyType.NAIVE).copy(username = "fixture-user", password = "fixture", tls = true,
                    sni = "example.invalid", naiveProtocol = "quic", transportType = "quic", congestionControl = "bbr")
            )
            return cases.map {
                val suffix = it.naiveProtocol ?: it.tsubasaLook ?: it.xhttpHttpVersion?.let { ver -> "xhttp-$ver" }
                arrayOf(it.type.name + (suffix?.let { tag -> "-$tag" } ?: ""), it)
            }
        }
    }
}
