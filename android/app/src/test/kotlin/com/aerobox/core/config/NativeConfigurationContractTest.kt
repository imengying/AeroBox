package com.aerobox.core.config

import com.aerobox.core.subscription.ProtocolRoundTripTest
import com.aerobox.core.`native`.RustTunOptions
import com.aerobox.data.model.CustomRuleSet
import com.aerobox.data.model.IPv6Mode
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.RoutingMode
import com.aerobox.data.model.RuleSetAction
import com.aerobox.data.model.RuleSetFormat
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Base64
import java.util.concurrent.TimeUnit

/** The production Kotlin generator feeds the production Rust/JNI validator. */
class NativeConfigurationContractTest {
    @get:Rule val storage = TemporaryFolder()

    @Test fun generatedVpnAndProbeDocumentsAreAcceptedByTheNativeRuntime() {
        val checker = System.getProperty("aerobox.nativeConfigChecker")
        assumeTrue("Run scripts/ci/run-regression-tests.sh for the native contract", !checker.isNullOrBlank())
        require(File(checker!!).canExecute()) { "Native config checker is not executable: $checker" }

        var count = 0
        fun check(label: String, document: String, tun: Boolean, rejectedField: String? = null) {
            val process = ProcessBuilder(checker, "--storage", storage.root.absolutePath).redirectErrorStream(true).start()
            try {
                process.outputStream.bufferedWriter().use { it.write(document) }
                assertTrue("$label: native validation timed out", process.waitFor(15, TimeUnit.SECONDS))
                val output = process.inputStream.bufferedReader().use { it.readText() }
                if (rejectedField != null) {
                    assertNotEquals("$label must be rejected", 0, process.exitValue())
                    assertTrue("$label: $output", output.contains(rejectedField))
                    count++
                    return
                }
                assertEquals("$label: $output", 0, process.exitValue())
                val report = JSONObject(output)
                assertEquals(label, tun, report.getBoolean("requiresTunDescriptor"))
                if (tun) {
                    val options = RustTunOptions.fromJson(report.getJSONObject("tun"))
                    val expected = JSONObject(document).getJSONArray("inbounds").getJSONObject(0).getJSONArray("address")
                    assertEquals(label, expected.length(), options.addresses.size)
                    assertEquals(label, 9000, options.mtu)
                    for (index in 0 until expected.length()) {
                        val prefix = expected.getString(index).split('/')
                        assertEquals(label, java.net.InetAddress.getByName(prefix[0]), options.addresses[index].address)
                        assertEquals(label, prefix[1].toInt(), options.addresses[index].length)
                    }
                    assertEquals(label, options.addresses.map { it.address.address.size }.toSet(),
                        options.dnsServers.map { it.address.size }.toSet())
                    assertTrue(label, options.dnsServers.none { dns -> options.addresses.any { it.address == dns } })
                }
                count++
            } finally {
                if (process.isAlive) process.destroyForcibly().waitFor()
            }
        }

        val nodes = ProtocolRoundTripTest.cases().map { it[1] as ProxyNode }.map { node ->
            if (node.type == ProxyType.VLESS) node.copy(
                publicKey = "3luN1eJ4ivPl3XBS3iPq8zu8bqFQNJsj3MzhSFhJU24"
            ) else node
        }
        for (node in nodes) {
            val label = "${node.type}/${node.naiveProtocol.orEmpty()}"
            check("$label probe", ConfigGenerator.generateUrlTestConfig(node), tun = false)
            check("$label VPN", ConfigGenerator.generateVpnConfig(node), tun = true)
            check("$label TCP-only", ConfigGenerator.generateVpnConfig(node.copy(network = "tcp")), tun = true)
        }

        val vmess = nodes.first { it.type == ProxyType.VMESS }
        for (transport in listOf("ws", "httpupgrade", "http", "grpc", "xhttp")) {
            val browser = vmess.copy(
                fingerprint = "chrome", transportType = transport,
                transportHeaders = when (transport) {
                    "grpc" -> null
                    "xhttp" -> "X-Token: secret"
                    else -> "X-Test: first\nx-test: second\nX-Empty:"
                },
                grpcPermitWithoutStream = if (transport == "grpc") true else null,
                transportIdleTimeout = if (transport in setOf("grpc", "http")) "5s" else null,
                transportPingTimeout = if (transport in setOf("grpc", "http")) "2s" else null,
                xhttpMode = if (transport == "xhttp") "packet-up" else null,
                xhttpHttpVersion = if (transport == "xhttp") "h2" else null,
                xhttpExtra = if (transport == "xhttp") """{"x_padding_bytes":"100-500","no_grpc_header":true}""" else null
            )
            check("browser/$transport", ConfigGenerator.generateUrlTestConfig(browser), tun = false)
        }
        check("XHTTP H3 QUIC", ConfigGenerator.generateUrlTestConfig(vmess.copy(
            transportType = "xhttp", transportPath = "/h3", xhttpMode = "stream-one",
            xhttpHttpVersion = "h3", fingerprint = null
        )), tun = false)
        check("XHTTP REALITY", ConfigGenerator.generateUrlTestConfig(
            nodes.first { it.type == ProxyType.VLESS }.copy(
                flow = null, transportType = "xhttp", transportPath = "/xhttp", xhttpMode = "auto"
            )
        ), tun = false)
        check("TLS named curves", ConfigGenerator.generateUrlTestConfig(vmess.copy(
            tlsCurvePreferences = "P256,P384,P521"
        )), tun = false)

        val fixtures = File(requireNotNull(System.getProperty("aerobox.rustFixtures")))
        fun pem(file: String, label: String) = "-----BEGIN $label-----\n" +
            Base64.getMimeEncoder(64, byteArrayOf(10)).encodeToString(File(fixtures, file).readBytes()) +
            "\n-----END $label-----\n"
        val cert = pem("ecdsa-cert.der", "CERTIFICATE")
        val client = vmess.copy(tlsCertificate = cert, tlsClientCertificate = cert,
            tlsClientKey = pem("ecdsa-key.der", "PRIVATE KEY"))
        check("TLS root and client credentials", ConfigGenerator.generateUrlTestConfig(client), tun = false)

        val anytls = nodes.first { it.type == ProxyType.ANYTLS }
        for (disabled in listOf(false, true)) {
            check("AnyTLS metadata/reuse/$disabled", ConfigGenerator.generateUrlTestConfig(anytls.copy(
                anytlsClientMetadata = "device=Android 测试", anytlsDisableReuse = disabled
            )), tun = false)
        }
        val http = nodes.first { it.type == ProxyType.HTTP }.copy(
            transportHost = null, transportPath = null, transportHeaders = null
        )
        for (tls in listOf(false, true)) {
            for (version in listOf(0, 1, 2)) {
                val h2 = version == 2 || version == 0 && tls
                check("HTTP/$tls/$version", ConfigGenerator.generateUrlTestConfig(http.copy(
                    tls = tls, httpVersion = version, httpDisableVersionFallback = false,
                    httpIdleTimeout = if (h2) "1.5s" else "0s", httpPingTimeout = if (h2) "250ms" else "0s"
                )), tun = false)
            }
        }
        check("HTTP strict H2", ConfigGenerator.generateUrlTestConfig(http.copy(
            tls = true, httpVersion = 2, httpDisableVersionFallback = true, alpn = "h2"
        )), tun = false)
        check("HTTP explicit H1 fallback", ConfigGenerator.generateUrlTestConfig(http.copy(
            tls = true, httpVersion = 2, httpDisableVersionFallback = false, alpn = "http/1.1"
        )), tun = false)
        val hy2 = nodes.first { it.type == ProxyType.HYSTERIA2 }
        for (congestion in listOf("bbr", "reno")) {
            check("HY2/$congestion", ConfigGenerator.generateUrlTestConfig(hy2.copy(
                serverPorts = "443,8443", hopInterval = "10s", hopIntervalMax = "30s",
                congestionControl = congestion, hysteria2DisableLossCompensation = true
            )), tun = false)
        }
        for (nodeWithTls in listOf(vmess, nodes.first { it.type == ProxyType.VLESS },
            nodes.first { it.type == ProxyType.TUIC }, nodes.first { it.type == ProxyType.NAIVE })) {
            check("TLS deadline/${nodeWithTls.type}", ConfigGenerator.generateUrlTestConfig(nodeWithTls.copy(
                tlsHandshakeTimeout = "250ms"
            )), tun = false)
        }
        val chainPin = Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256")
            .digest(File(fixtures, "ecdsa-cert.der").readBytes()))
        check("TLS chain pin", ConfigGenerator.generateUrlTestConfig(vmess.copy(
            tlsCertificateChainSha256 = chainPin
        )), tun = false)

        val encrypted = "mlkem768x25519plus.native.0rtt.pOCSkrZRwni5dyxWn1-puxPZBrRqtoyd-dwrRAn4ogk"
        val vless = ProxyNode(name = "encrypted", type = ProxyType.VLESS, server = "proxy.test", port = 443,
            uuid = "00112233-4455-4677-8899-aabbccddeeff", vlessEncryption = encrypted)
        for (vision in listOf(false, true)) {
            for (transport in listOf(null, "ws", "grpc")) {
                check("encrypted VLESS/$vision/$transport", ConfigGenerator.generateUrlTestConfig(vless.copy(
                    flow = if (vision) "xtls-rprx-vision" else null, transportType = transport,
                    tls = transport == "grpc"
                )), tun = false)
            }
        }
        check("encrypted VLESS/REALITY", ConfigGenerator.generateUrlTestConfig(
            nodes.first { it.type == ProxyType.VLESS }.copy(vlessEncryption = encrypted)
        ), tun = false)
        for ((tx, rx) in listOf(true to false, false to true, true to true)) {
            for (nodeWithTls in listOf(vmess, nodes.first { it.type == ProxyType.NAIVE }.copy(naiveProtocol = "https"))) {
                check("kTLS/${nodeWithTls.type}/$tx/$rx", ConfigGenerator.generateUrlTestConfig(nodeWithTls.copy(
                    tlsKernelTx = tx, tlsKernelRx = rx, tlsFragment = null, tlsRecordFragment = null
                )), tun = false)
            }
        }
        for (hopping in listOf(false, true)) {
            check("Gecko/$hopping", ConfigGenerator.generateUrlTestConfig(hy2.copy(
                obfsType = "gecko", obfsPassword = "gecko-fixture", obfsMinPacketSize = 80,
                obfsMaxPacketSize = 1232, serverPorts = if (hopping) "443,8443" else null,
                hopInterval = if (hopping) "10s" else null, hopIntervalMax = if (hopping) "30s" else null
            )), tun = false)
        }

        for ((invalid, field) in listOf(
            nodes.first { it.type == ProxyType.SHADOWSOCKS }.copy(plugin = "shadow-tls") to ".plugin",
            nodes.first { it.type == ProxyType.NAIVE }.copy(naiveInsecureConcurrency = 0) to "Naive concurrency must be positive",
            nodes.first { it.type == ProxyType.NAIVE }.copy(naiveInsecureConcurrency = -1) to "invalid client config group",
            vmess.copy(wsMaxEarlyData = -1) to "invalid client config group",
            vmess.copy(muxEnabled = true, muxProtocol = "unsupported-mux") to "multiplex.protocol",
            vmess.copy(alpn = "h2") to "tls.alpn",
            vmess.copy(tlsKernelTx = true, tlsFragment = true) to "fragmentation",
            hy2.copy(tlsKernelTx = true) to "kernel_tx",
            vless.copy(vlessEncryption = "bad-key") to "VLESS encryption",
            hy2.copy(obfsType = "gecko", obfsMinPacketSize = 2049) to "min_packet_size",
            vmess.copy(tlsHandshakeTimeout = "1us") to "handshake_timeout",
            vmess.copy(tlsCertificateChainSha256 = "YWJj") to "certificate_chain_sha256",
            http.copy(tls = true, httpVersion = 2, httpDisableVersionFallback = true, alpn = "http/1.1") to "tls.alpn",
            vmess.copy(tls = false, transportType = "xhttp", xhttpHttpVersion = "h3") to "transport",
            nodes.first { it.type == ProxyType.VLESS }.copy(flow = null, transportType = "xhttp", xhttpHttpVersion = "h1") to "REALITY XHTTP requires H2"
        )) {
            check("unsupported/$field", ConfigGenerator.generateUrlTestConfig(invalid),
                tun = false, rejectedField = field)
        }

        // Keep private rule-cache preparation covered without enabling another listener.
        val node = nodes.first { it.type == ProxyType.SOCKS }
        val rule = CustomRuleSet(1, "custom", "https://rules.example/test.json",
            RuleSetFormat.SOURCE, RuleSetAction.DIRECT, enabled = true)
        for (mode in RoutingMode.entries) {
            for (ipv6 in IPv6Mode.entries) {
                val document = ConfigGenerator.generateVpnConfig(node, routingMode = mode, ipv6Mode = ipv6,
                    customRuleSets = listOf(rule))
                val inbounds = JSONObject(document).getJSONArray("inbounds")
                assertEquals(1, inbounds.length())
                assertEquals("tun", inbounds.getJSONObject(0).getString("type"))
                check("$mode/$ipv6/TUN", document, tun = true)
            }
        }
        println("Native configuration contract: $count generated documents checked")
    }
}
