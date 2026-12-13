package com.aerobox.core.subscription

import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.normalizeTlsFingerprint
import org.json.JSONArray
import org.json.JSONObject
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor
import java.util.Base64

/**
 * Clash/Clash Meta YAML parser.
 * Only reads the `proxies:` list and maps each node into the app's internal model.
 */
object ClashParser {

    private val bandwidthPattern = Regex("""^(\d+)(?:\s*([KMGT]?)([Bb])ps)?$""")

    data class ClashParseResult(
        val nodes: List<ProxyNode>,
        val diagnostics: ParseDiagnostics = ParseDiagnostics()
    )

    fun parseClashYaml(content: String): ClashParseResult? {
        if (!content.contains("proxies:")) return null
        val root = loadYamlRoot(content) ?: return null
        val proxies = value(root, "proxies") as? List<*> ?: return null
        val hasProxy = proxies.any { item ->
            val proxy = item as? Map<*, *> ?: return@any false
            stringValue(proxy, "name") != null &&
                (stringValue(proxy, "type") != null || stringValue(proxy, "server") != null)
        }
        if (!hasProxy) return null

        val nodes = mutableListOf<ProxyNode>()
        var diagnostics = ParseDiagnostics()
        proxies.forEach { item ->
            when (val result = parseProxyItemDetailed(item as? Map<*, *>)) {
                is ProxyParseResult.Success -> nodes += result.node
                is ProxyParseResult.Ignored -> diagnostics = diagnostics.withIgnored(result.reason)
            }
        }
        return ClashParseResult(nodes = nodes, diagnostics = diagnostics)
    }

    private fun loadYamlRoot(content: String): Any? {
        return runCatching {
            val options = LoaderOptions().apply {
                maxAliasesForCollections = 50
                codePointLimit = 8 * 1024 * 1024 // 8 MB limit
            }
            Yaml(SafeConstructor(options)).load<Any?>(content)
        }.getOrNull()
    }
    private sealed interface ProxyParseResult {
        data class Success(val node: ProxyNode) : ProxyParseResult
        data class Ignored(val reason: String) : ProxyParseResult
    }

    private fun parseProxyItemDetailed(map: Map<*, *>?): ProxyParseResult {
        if (map.isNullOrEmpty()) return ProxyParseResult.Ignored("invalid_clash_proxy_item")

        val name = stringValue(map, "name")
            ?: return ProxyParseResult.Ignored("missing_clash_name")
        val typeStr = stringValue(map, "type")?.lowercase()
            ?: return ProxyParseResult.Ignored("missing_clash_type")
        val server = stringValue(map, "server")
            ?: return ProxyParseResult.Ignored("missing_clash_endpoint")

        val type = when (typeStr) {
            "ss", "shadowsocks" -> {
                val method = firstNonBlank(
                    stringValue(map, "cipher"),
                    stringValue(map, "method")
                ).orEmpty()
                if (method.startsWith("2022-")) ProxyType.SHADOWSOCKS_2022 else ProxyType.SHADOWSOCKS
            }
            "vmess" -> ProxyType.VMESS
            "vless" -> ProxyType.VLESS
            "trojan" -> ProxyType.TROJAN
            "anytls" -> ProxyType.ANYTLS
            "hysteria2", "hy2" -> ProxyType.HYSTERIA2
            "tuic" -> ProxyType.TUIC
            "naive", "naive+https", "naive+quic" -> ProxyType.NAIVE
            "socks", "socks5" -> ProxyType.SOCKS
            "http", "https" -> ProxyType.HTTP
            else -> return ProxyParseResult.Ignored("unsupported_clash_type")
        }
        if ((type == ProxyType.SHADOWSOCKS || type == ProxyType.SHADOWSOCKS_2022) && isShadowTlsSsPlugin(map)) {
            return ProxyParseResult.Ignored("unsupported_clash_type")
        }
        UnsupportedNodeOptions.find(type, map)?.let {
            return ProxyParseResult.Ignored("unsupported_node_option:$it")
        }
        val importedOptions = try {
            ImportedNodeOptions.read(type, map, ImportedNodeOptions.Format.CLASH)
        } catch (error: ImportedNodeOptions.InvalidField) {
            return ProxyParseResult.Ignored("invalid_node_option:${error.field}")
        }
        val udp = value(map, "udp")
        if (udp != null && udp !is Boolean) return ProxyParseResult.Ignored("invalid_clash_udp")
        val hysteriaServerPorts = firstNonBlank(
            joinedValue(map, "server-ports"),
            joinedValue(map, "server_ports"),
            joinedValue(map, "ports"),
            joinedValue(map, "mport")
        )
        val port: Int = intValue(map, "port")
            ?: (if (type == ProxyType.HYSTERIA2) UriNodeParser.firstPortFromPortList(hysteriaServerPorts) else null)
            ?: (if (type == ProxyType.NAIVE) 443 else null)
            ?: return ProxyParseResult.Ignored("missing_clash_endpoint")
        val naiveProtocol = if (type == ProxyType.NAIVE) {
            resolveNaiveProtocol(
                typeStr,
                stringValue(map, "protocol"),
                stringValue(map, "proto"),
                booleanValue(map, "quic")
            )
        } else {
            null
        }
        val hasRealityKey = !stringValue(map, "reality-opts", "public-key").isNullOrBlank() ||
            !stringValue(map, "reality-opts", "public_key").isNullOrBlank() ||
            !stringValue(map, "public-key").isNullOrBlank() ||
            !stringValue(map, "pbk").isNullOrBlank()
        val rawSecurity = stringValue(map, "security")
        val tlsSecurity = firstNonBlank(
            rawSecurity,
            if (hasRealityKey) "reality" else null
        )

        val tls = when {
            type == ProxyType.NAIVE || type == ProxyType.ANYTLS -> true
            type == ProxyType.TROJAN || type == ProxyType.HYSTERIA2 || type == ProxyType.TUIC -> true
            typeStr == "https" -> true
            booleanValue(map, "tls") == true -> true
            tlsSecurity.equals("tls", ignoreCase = true) ||
                tlsSecurity.equals("reality", ignoreCase = true) -> true
            else -> false
        }

        val network = firstNonBlank(
            stringValue(map, "network"),
            stringValue(map, "net")
        ) ?: when {
            hasValue(map, "ws-opts", "path") || hasValue(map, "ws-opts", "headers", "Host") || hasValue(map, "ws-path") -> "ws"
            hasValue(map, "grpc-opts", "grpc-service-name") || hasValue(map, "grpc-service-name") -> "grpc"
            hasValue(map, "h2-opts", "path") || hasValue(map, "h2-opts", "host") -> "h2"
            hasValue(map, "http-opts", "path") || hasValue(map, "http-opts", "host") || hasValue(map, "http-opts", "headers", "Host") -> "http"
            hasValue(map, "http-upgrade-path") || hasValue(map, "http-upgrade-host") -> "httpupgrade"
            else -> null
        }
        val transportType = if (type == ProxyType.NAIVE && naiveProtocol == "quic") {
            "quic"
        } else {
            UriNodeParser.resolveTransportType(network)
        }
        if (network != null && network.lowercase() != "tcp" && transportType == null) {
            return ProxyParseResult.Ignored("unsupported_clash_transport")
        }
        val wsOpts = value(map, "ws-opts")
        val smux = value(map, "smux")
        val muxValues = mapOf(
            "max_connections" to firstNonNullValue(value(smux, "max-connections"), value(smux, "max_connections")),
            "min_streams" to firstNonNullValue(value(smux, "min-streams"), value(smux, "min_streams")),
            "max_streams" to firstNonNullValue(value(smux, "max-streams"), value(smux, "max_streams")),
            "brutal.up_mbps" to firstNonNullValue(value(smux, "brutal-opts", "up-mbps"),
                value(smux, "brutal_opts", "up_mbps"), value(smux, "brutal-opts", "up"), value(smux, "brutal_opts", "up")),
            "brutal.down_mbps" to firstNonNullValue(value(smux, "brutal-opts", "down-mbps"),
                value(smux, "brutal_opts", "down_mbps"), value(smux, "brutal-opts", "down"), value(smux, "brutal_opts", "down"))
        )
        muxValues.entries.firstOrNull { (_, value) -> value != null && value.toString().trim().toIntOrNull() == null }
            ?.let { return ProxyParseResult.Ignored("invalid_multiplex_number:${it.key}") }
        val muxNumbers = muxValues.mapValues { (_, value) -> value?.toString()?.trim()?.toIntOrNull() }
        val clashEchOptions = firstNonNullValue(
            value(map, "ech-opts"),
            value(map, "ech_opts")
        )
        val echOptions = clashEchOptions ?: value(map, "tls", "ech")
        val upMbps = if (type == ProxyType.HYSTERIA2) firstNonNullValue(
            value(map, "up"), value(map, "up-mbps"), value(map, "up_mbps")
        )?.let {
            bandwidthMbps(it) ?: return ProxyParseResult.Ignored("unrepresentable_clash_up_bandwidth")
        } else null
        val downMbps = if (type == ProxyType.HYSTERIA2) firstNonNullValue(
            value(map, "down"), value(map, "down-mbps"), value(map, "down_mbps")
        )?.let {
            bandwidthMbps(it) ?: return ProxyParseResult.Ignored("unrepresentable_clash_down_bandwidth")
        } else null
        val anytlsCheckInterval = if (type == ProxyType.ANYTLS) value(map, "idle-session-check-interval")?.let {
            secondsValue(it) ?: return ProxyParseResult.Ignored("invalid_clash_idle_session_check_interval")
        } else null
        val anytlsTimeout = if (type == ProxyType.ANYTLS) value(map, "idle-session-timeout")?.let {
            secondsValue(it) ?: return ProxyParseResult.Ignored("invalid_clash_idle_session_timeout")
        } else null
        val anytlsMinIdle = if (type == ProxyType.ANYTLS) value(map, "min-idle-session")?.let {
            it.toString().toIntOrNull()?.takeIf { count -> count >= 0 }
                ?: return ProxyParseResult.Ignored("invalid_clash_min_idle_session")
        } else null
        val clientCertificate = multiLineValue(map, "certificate")
        val clientKey = multiLineValue(map, "private-key")
        val tuicHeartbeat = if (type == ProxyType.TUIC) value(map, "heartbeat-interval")?.let {
            val millis = it.toString().toLongOrNull()?.takeIf { count -> count >= 0 }
                ?: return ProxyParseResult.Ignored("invalid_clash_heartbeat_interval")
            "${millis}ms"
        } else null
        val certificatePinSources = listOf(
            "fingerprint" to value(map, "fingerprint"),
            "certificate-sha256" to value(map, "certificate-sha256"),
            "certificate_sha256" to value(map, "certificate_sha256"),
            "tls.certificate-sha256" to value(map, "tls", "certificate-sha256"),
            "tls.certificate_sha256" to value(map, "tls", "certificate_sha256")
        ).filter { (_, source) -> source != null && source != "" && source != emptyList<Any>() }
        if (certificatePinSources.size > 1) {
            return ProxyParseResult.Ignored("conflicting_clash_certificate_pins")
        }
        val certificatePins = certificatePinSources.singleOrNull()?.let { (key, source) ->
            val pins = when {
                source is String -> listOf(source)
                source is List<*> && key != "fingerprint" -> source
                else -> return ProxyParseResult.Ignored("invalid_clash_certificate_pins")
            }
            if (pins.any { pin ->
                    val hex = (pin as? String)?.replace(":", "")?.replace(" ", "")
                    hex == null || hex.length != 64 || !hex.all { it in "0123456789abcdefABCDEF" }
                }) return ProxyParseResult.Ignored("invalid_clash_certificate_pins")
            pins.joinToString(",")
        }
        val fingerprintPin = if (certificatePinSources.singleOrNull()?.first == "fingerprint") {
            if (!importedOptions.tlsCertificateChainSha256.isNullOrBlank()) {
                return ProxyParseResult.Ignored("conflicting_clash_certificate_pins")
            }
            val hex = certificatePins!!.replace(":", "").replace(" ", "")
            Base64.getEncoder().encodeToString(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        } else null
        val transportPath = firstNonBlank(
            stringValue(map, "ws-opts", "path"),
            stringValue(map, "ws-path"),
            stringValue(map, "h2-opts", "path"),
            stringValue(map, "http-opts", "path"),
            stringValue(map, "http-upgrade-path"),
            stringValue(map, "path")
        )
        val transportHost = firstNonBlank(
            joinedValue(map, "ws-opts", "headers", "Host"),
            joinedValue(map, "ws-opts", "headers", "host"),
            joinedValue(map, "ws-opts", "host"),
            joinedValue(map, "h2-opts", "host"),
            joinedValue(map, "http-opts", "host"),
            joinedValue(map, "http-opts", "headers", "Host"),
            joinedValue(map, "http-opts", "headers", "host"),
            joinedValue(map, "http-upgrade-host"),
            joinedValue(map, "host")
        )
        val transportServiceName = firstNonBlank(
            stringValue(map, "grpc-opts", "grpc-service-name"),
            stringValue(map, "grpc-opts", "service-name"),
            stringValue(map, "grpc-opts", "serviceName"),
            stringValue(map, "grpc-service-name"),
            stringValue(map, "service-name"),
            stringValue(map, "serviceName"),
            if (transportType == "grpc") transportPath else null
        )

        val insecure = insecureEnabled(map)

        val fingerprint = firstNonBlank(
            stringValue(map, "client-fingerprint"),
            stringValue(map, "global-client-fingerprint")
        )

        val publicKey = firstNonBlank(
            stringValue(map, "public-key"),
            stringValue(map, "pbk"),
            stringValue(map, "reality-opts", "public-key"),
            stringValue(map, "reality-opts", "public_key")
        )

        val shortId = firstNonBlank(
            stringValue(map, "short-id"),
            stringValue(map, "sid"),
            stringValue(map, "reality-opts", "short-id"),
            stringValue(map, "reality-opts", "short_id"),
            stringValue(map, "reality-opts", "shortid")
        )

        val transportHeaders = firstNonBlank(
            headersValue(value(map, "ws-opts", "headers")),
            headersValue(value(map, "h2-opts", "headers")),
            headersValue(value(map, "http-opts", "headers")),
            headersValue(value(map, "http-upgrade-opts", "headers")),
            headersValue(value(map, "headers"))
        )

        return ProxyParseResult.Success(
            importedOptions.copy(tlsCertificateChainSha256 = fingerprintPin ?: importedOptions.tlsCertificateChainSha256).applyTo(ProxyNode(
            name = name,
            type = type,
            network = if (udp == false) "tcp" else null,
            server = server,
            port = port,
            bindInterface = firstNonBlank(
                stringValue(map, "interface-name"),
                stringValue(map, "interface_name")
            ),
            connectTimeout = firstNonBlank(
                stringValue(map, "connect-timeout"),
                stringValue(map, "connect_timeout")
            ),
            tcpFastOpen = booleanValue(map, "tfo")
                ?: booleanValue(map, "tcp-fast-open")
                ?: booleanValue(map, "tcp_fast_open"),
            tcpMultiPath = booleanValue(map, "tcp-multi-path")
                ?: booleanValue(map, "tcp_multi_path")
                ?: booleanValue(map, "mptcp"),
            udpFragment = booleanValue(map, "udp-fragment") ?: booleanValue(map, "udp_fragment"),
            networkStrategy = firstNonBlank(
                stringValue(map, "network-strategy"),
                stringValue(map, "network_strategy")
            ),
            networkType = firstNonBlank(
                joinedValue(map, "network-type"),
                joinedValue(map, "network_type")
            ),
            fallbackNetworkType = firstNonBlank(
                joinedValue(map, "fallback-network-type"),
                joinedValue(map, "fallback_network_type")
            ),
            fallbackDelay = firstNonBlank(
                stringValue(map, "fallback-delay"),
                stringValue(map, "fallback_delay")
            ),
            disableTcpKeepAlive = booleanValue(map, "disable-tcp-keep-alive")
                ?: booleanValue(map, "disable_tcp_keep_alive"),
            tcpKeepAlive = firstNonBlank(
                stringValue(map, "tcp-keep-alive"),
                stringValue(map, "tcp_keep_alive")
            ),
            tcpKeepAliveInterval = firstNonBlank(
                stringValue(map, "tcp-keep-alive-interval"),
                stringValue(map, "tcp_keep_alive_interval")
            ),
            uuid = firstNonBlank(stringValue(map, "uuid"), stringValue(map, "id")),
            globalPadding = booleanValue(map, "global-padding")
                ?: booleanValue(map, "global_padding"),
            authenticatedLength = booleanValue(map, "authenticated-length")
                ?: booleanValue(map, "authenticated_length"),
            password = firstNonBlank(
                stringValue(map, "password"),
                stringValue(map, "passwd"),
                stringValue(map, "auth"),
                stringValue(map, "token")
            ),
            method = if (type == ProxyType.VMESS) {
                null
            } else {
                firstNonBlank(stringValue(map, "cipher"), stringValue(map, "method"))
            },
            flow = stringValue(map, "flow"),
            security = when (type) {
                ProxyType.NAIVE -> null
                ProxyType.VMESS -> firstNonBlank(
                    stringValue(map, "cipher"),
                    rawSecurity?.takeUnless {
                        it.equals("tls", ignoreCase = true) || it.equals("reality", ignoreCase = true)
                    }
                )
                else -> tlsSecurity
            },
            transportType = transportType,
            tls = tls,
            sni = firstNonBlank(
                stringValue(map, "sni"),
                stringValue(map, "servername"),
                stringValue(map, "server-name")
            ),
            transportHost = transportHost,
            transportPath = if (transportType == "grpc") null else transportPath,
            transportMethod = firstNonBlank(
                stringValue(map, "http-opts", "method"),
                stringValue(map, "transport-method"),
                stringValue(map, "transport_method")
            ),
            transportHeaders = transportHeaders,
            transportIdleTimeout = firstNonBlank(
                stringValue(map, "grpc-opts", "idle-timeout"),
                stringValue(map, "grpc-opts", "idle_timeout"),
                stringValue(map, "http-opts", "idle-timeout"),
                stringValue(map, "http-opts", "idle_timeout")
            ),
            transportPingTimeout = firstNonBlank(
                stringValue(map, "grpc-opts", "ping-timeout"),
                stringValue(map, "grpc-opts", "ping_timeout"),
                stringValue(map, "http-opts", "ping-timeout"),
                stringValue(map, "http-opts", "ping_timeout")
            ),
            grpcPermitWithoutStream = booleanValue(map, "grpc-opts", "permit-without-stream")
                ?: booleanValue(map, "grpc-opts", "permit_without_stream")
                ?: booleanValue(map, "grpc-permit-without-stream")
                ?: booleanValue(map, "grpc_permit_without_stream"),
            transportServiceName = transportServiceName,
            wsEarlyDataHeaderName = firstNonBlank(
                stringValue(wsOpts, "early-data-header-name"),
                stringValue(wsOpts, "early_data_header_name")
            ),
            alpn = firstNonBlank(
                joinedValue(map, "alpn"),
                joinedValue(map, "tls", "alpn")
            ),
            tlsDisableSni = booleanValue(map, "tls", "disable-sni")
                ?: booleanValue(map, "tls", "disable_sni")
                ?: booleanValue(map, "disable-sni")
                ?: booleanValue(map, "disable_sni"),
            tlsMinVersion = firstNonBlank(
                stringValue(map, "tls", "min-version"),
                stringValue(map, "tls", "min_version"),
                stringValue(map, "tls-min-version"),
                stringValue(map, "tls_min_version"),
                stringValue(map, "min-version"),
                stringValue(map, "min_version")
            ),
            tlsMaxVersion = firstNonBlank(
                stringValue(map, "tls", "max-version"),
                stringValue(map, "tls", "max_version"),
                stringValue(map, "tls-max-version"),
                stringValue(map, "tls_max_version"),
                stringValue(map, "max-version"),
                stringValue(map, "max_version")
            ),
            tlsCipherSuites = firstNonBlank(
                joinedValue(map, "tls", "cipher-suites"),
                joinedValue(map, "tls", "cipher_suites"),
                joinedValue(map, "cipher-suites"),
                joinedValue(map, "cipher_suites")
            ),
            tlsCurvePreferences = firstNonBlank(
                joinedValue(map, "tls", "curve-preferences"),
                joinedValue(map, "tls", "curve_preferences"),
                joinedValue(map, "curve-preferences"),
                joinedValue(map, "curve_preferences")
            ),
            fingerprint = normalizeTlsFingerprint(fingerprint),
            publicKey = if (type == ProxyType.NAIVE) null else publicKey,
            shortId = if (type == ProxyType.NAIVE) null else shortId,
            packetEncoding = firstNonBlank(
                stringValue(map, "packet-encoding"),
                stringValue(map, "packet_encoding")
            ).takeIf { type == ProxyType.VMESS || type == ProxyType.VLESS },
            username = stringValue(map, "username"),
            socksVersion = if (type == ProxyType.SOCKS) stringValue(map, "version") else null,
            allowInsecure = insecure,
            plugin = normalizeClashPluginName(stringValue(map, "plugin")),
            pluginOpts = firstNonBlank(
                pluginOptionsValue(stringValue(map, "plugin"), value(map, "plugin-opts")),
                pluginOptionsValue(stringValue(map, "plugin"), value(map, "plugin_opts"))
            ),
            obfsType = importedOptions.obfsType,
            obfsPassword = firstNonBlank(
                stringValue(map, "obfs-password"),
                stringValue(map, "obfs_password")
            ),
            serverPorts = hysteriaServerPorts,
            hopInterval = firstNonBlank(
                stringValue(map, "hop-interval"),
                stringValue(map, "hop_interval")
            ),
            upMbps = upMbps,
            downMbps = downMbps,
            brutalDebug = booleanValue(map, "brutal-debug") ?: booleanValue(map, "brutal_debug"),
            muxEnabled = booleanValue(smux, "enabled"),
            muxProtocol = firstNonBlank(
                stringValue(smux, "protocol"),
                stringValue(map, "smux", "protocol")
            ),
            muxMaxConnections = muxNumbers["max_connections"],
            muxMinStreams = muxNumbers["min_streams"],
            muxMaxStreams = muxNumbers["max_streams"],
            muxPadding = booleanValue(smux, "padding"),
            muxBrutalEnabled = booleanValue(smux, "brutal-opts", "enabled")
                ?: booleanValue(smux, "brutal_opts", "enabled"),
            muxBrutalUpMbps = muxNumbers["brutal.up_mbps"],
            muxBrutalDownMbps = muxNumbers["brutal.down_mbps"],
            congestionControl = firstNonBlank(
                stringValue(map, "congestion-controller"),
                stringValue(map, "congestion_control"),
                stringValue(map, "congestion-control"),
                stringValue(map, "quic-congestion-control"),
                stringValue(map, "quic_congestion_control")
            ),
            udpRelayMode = firstNonBlank(
                stringValue(map, "udp-relay-mode"),
                stringValue(map, "udp_relay_mode")
            ),
            udpOverStream = booleanValue(map, "udp-over-stream") ?: booleanValue(map, "udp_over_stream"),
            zeroRttHandshake = booleanValue(map, "zero-rtt-handshake")
                ?: booleanValue(map, "zero_rtt_handshake")
                ?: booleanValue(map, "reduce-rtt"),
            heartbeat = firstNonBlank(
                stringValue(map, "heartbeat"),
                stringValue(map, "tuic-heartbeat"),
                stringValue(map, "tuic_heartbeat"),
                tuicHeartbeat
            ),
            anytlsIdleSessionCheckInterval = anytlsCheckInterval,
            anytlsIdleSessionTimeout = anytlsTimeout,
            anytlsMinIdleSession = anytlsMinIdle,
            naiveProtocol = naiveProtocol,
            naiveExtraHeaders = headersValue(
                firstNonNullValue(
                    value(map, "extra-headers"),
                    value(map, "extra_headers")
                )
            ),
            naiveStreamReceiveWindow = firstNonBlank(
                stringValue(map, "stream-receive-window"),
                stringValue(map, "stream_receive_window")
            ),
            naiveQuicSessionReceiveWindow = firstNonBlank(
                stringValue(map, "quic-session-receive-window"),
                stringValue(map, "quic_session_receive_window")
            ),
            tlsCertificate = firstNonBlank(
                multiLineValue(map, "cert"),
                multiLineValue(map, "tls", "cert"),
                multiLineValue(map, "tls", "certificate")
            ),
            tlsCertificatePath = firstNonBlank(
                stringValue(map, "certificate-path"),
                stringValue(map, "certificate_path"),
                stringValue(map, "cert-path"),
                stringValue(map, "cert_path"),
                stringValue(map, "tls", "certificate-path"),
                stringValue(map, "tls", "certificate_path")
            ),
            tlsCertificatePublicKeySha256 = firstNonBlank(
                joinedValue(map, "certificate-public-key-sha256"),
                joinedValue(map, "certificate_public_key_sha256"),
                joinedValue(map, "tls", "certificate-public-key-sha256"),
                joinedValue(map, "tls", "certificate_public_key_sha256")
            ),
            tlsCertificateSha256 = certificatePins.takeIf { fingerprintPin == null },
            tlsClientCertificate = firstNonBlank(
                clientCertificate?.takeIf { it.startsWith("-----BEGIN ") },
                multiLineValue(map, "client-certificate"),
                multiLineValue(map, "client_certificate"),
                multiLineValue(map, "tls", "client-certificate"),
                multiLineValue(map, "tls", "client_certificate")
            ),
            tlsClientCertificatePath = firstNonBlank(
                clientCertificate?.takeUnless { it.startsWith("-----BEGIN ") },
                stringValue(map, "client-certificate-path"),
                stringValue(map, "client_certificate_path"),
                stringValue(map, "tls", "client-certificate-path"),
                stringValue(map, "tls", "client_certificate_path")
            ),
            tlsClientKey = firstNonBlank(
                clientKey?.takeIf { it.startsWith("-----BEGIN ") },
                multiLineValue(map, "client-key"),
                multiLineValue(map, "client_key"),
                multiLineValue(map, "tls", "client-key"),
                multiLineValue(map, "tls", "client_key")
            ),
            tlsClientKeyPath = firstNonBlank(
                clientKey?.takeUnless { it.startsWith("-----BEGIN ") },
                stringValue(map, "client-key-path"),
                stringValue(map, "client_key_path"),
                stringValue(map, "tls", "client-key-path"),
                stringValue(map, "tls", "client_key_path")
            ),
            tlsFragment = booleanValue(map, "tls", "fragment")
                ?: booleanValue(map, "tls-fragment")
                ?: booleanValue(map, "tls_fragment")
                ?: booleanValue(map, "fragment"),
            tlsFragmentFallbackDelay = firstNonBlank(
                stringValue(map, "tls", "fragment-fallback-delay"),
                stringValue(map, "tls", "fragment_fallback_delay"),
                stringValue(map, "fragment-fallback-delay"),
                stringValue(map, "fragment_fallback_delay")
            ),
            tlsRecordFragment = booleanValue(map, "tls", "record-fragment")
                ?: booleanValue(map, "tls", "record_fragment")
                ?: booleanValue(map, "record-fragment")
                ?: booleanValue(map, "record_fragment"),
            tlsKernelTx = booleanValue(map, "tls", "kernel-tx")
                ?: booleanValue(map, "tls", "kernel_tx")
                ?: booleanValue(map, "kernel-tx")
                ?: booleanValue(map, "kernel_tx"),
            tlsKernelRx = booleanValue(map, "tls", "kernel-rx")
                ?: booleanValue(map, "tls", "kernel_rx")
                ?: booleanValue(map, "kernel-rx")
                ?: booleanValue(map, "kernel_rx"),
            echEnabled = booleanValue(echOptions, "enable")
                ?: booleanValue(echOptions, "enabled")
                ?: (if (clashEchOptions != null) false else null)
                ?: booleanValue(map, "ech")
                ?: booleanValue(map, "ech-enabled")
                ?: booleanValue(map, "ech_enabled"),
            echConfig = firstNonBlank(
                multiLineValue(clashEchOptions, "config")?.let { config ->
                    val trimmed = config.trim()
                    if (trimmed.startsWith("-----BEGIN ")) trimmed
                    else "-----BEGIN ECH CONFIGS-----\n$trimmed\n-----END ECH CONFIGS-----"
                },
                multiLineValue(map, "tls", "ech", "config"),
                multiLineValue(map, "ech-config"),
                multiLineValue(map, "ech_config")
            ),
            echConfigPath = firstNonBlank(
                stringValue(echOptions, "config-path"),
                stringValue(echOptions, "config_path"),
                stringValue(map, "ech-config-path"),
                stringValue(map, "ech_config_path")
            ),
            echQueryServerName = firstNonBlank(
                stringValue(echOptions, "query-server-name"),
                stringValue(echOptions, "query_server_name"),
                stringValue(map, "ech-query-server-name"),
                stringValue(map, "ech_query_server_name")
            )
        ))
        )
    }

    private fun isShadowTlsSsPlugin(map: Map<*, *>): Boolean {
        return stringValue(map, "plugin")?.equals("shadow-tls", ignoreCase = true) == true
    }

    private fun insecureEnabled(source: Any?): Boolean {
        return insecureOptionKeys.any { key ->
            booleanValue(source, key) == true || booleanValue(source, "tls", key) == true
        }
    }

    private fun value(source: Any?, vararg path: String): Any? {
        var current: Any? = source
        for (segment in path) {
            val map = current as? Map<*, *> ?: return null
            current = map.entries.firstOrNull { entry ->
                entry.key?.toString()?.equals(segment, ignoreCase = true) == true
            }?.value
        }
        return current
    }

    private fun hasValue(source: Any?, vararg path: String): Boolean {
        return value(source, *path) != null
    }

    private fun firstNonNullValue(vararg values: Any?): Any? {
        return values.firstOrNull { it != null }
    }

    private fun stringValue(source: Any?, vararg path: String): String? {
        return scalarString(value(source, *path))
    }

    private fun joinedValue(source: Any?, vararg path: String): String? {
        val resolved = value(source, *path)
        val parts = when (resolved) {
            is List<*> -> resolved.mapNotNull { scalarString(it) }
            else -> listOfNotNull(scalarString(resolved))
        }
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    private fun multiLineValue(source: Any?, vararg path: String): String? {
        val resolved = value(source, *path)
        val parts = when (resolved) {
            is List<*> -> resolved.mapNotNull { scalarString(it) }
            else -> listOfNotNull(scalarString(resolved))
        }
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return parts.takeIf { it.isNotEmpty() }?.joinToString("\n")
    }

    private fun intValue(source: Any?, vararg path: String): Int? {
        val resolved = value(source, *path) ?: return null
        return when (resolved) {
            is Number -> resolved.toInt()
            else -> resolved.toString().trim().toIntOrNull()
        }
    }

    // Mihomo rates are decimal bits/bytes per second; the model stores whole Mbps.
    private fun bandwidthMbps(value: Any): Int? {
        val match = bandwidthPattern.matchEntire(value.toString().trim()) ?: return null
        val amount = match.groupValues[1].toLongOrNull() ?: return null
        if (match.groupValues[3].isEmpty()) return amount.takeIf { it <= Int.MAX_VALUE }?.toInt()
        val scale = when (match.groupValues[2]) {
            "K" -> 1_000L
            "M" -> 1_000_000L
            "G" -> 1_000_000_000L
            "T" -> 1_000_000_000_000L
            else -> 1L
        } * if (match.groupValues[3] == "B") 8 else 1
        if (amount > Long.MAX_VALUE / scale) return null
        val bitsPerSecond = amount * scale
        if (bitsPerSecond % 1_000_000 != 0L) return null
        return (bitsPerSecond / 1_000_000).takeIf { it <= Int.MAX_VALUE }?.toInt()
    }

    private fun secondsValue(value: Any): String? =
        value.toString().toLongOrNull()?.takeIf { it >= 0 }?.let { "${it}s" }

    private fun booleanValue(source: Any?, vararg path: String): Boolean? {
        val resolved = value(source, *path) ?: return null
        return when (resolved) {
            is Boolean -> resolved
            is Number -> resolved.toInt() != 0
            is String -> when (resolved.trim().lowercase()) {
                "true", "yes", "on", "1" -> true
                "false", "no", "off", "0" -> false
                else -> null
            }
            else -> null
        }
    }

    private fun scalarString(value: Any?): String? {
        return when (value) {
            null -> null
            is String -> value.trim().takeIf { it.isNotEmpty() }
            is Number, is Boolean -> value.toString()
            else -> null
        }
    }

    private fun firstNonBlank(vararg values: String?): String? =
        UriNodeParser.firstNonBlank(*values)

    // Clash entries already matched a Naive type above, so unknown/blank protocol
    // values can safely fall back to the default HTTPS transport.
    private fun resolveNaiveProtocol(type: String, protocol: String?, proto: String?, quic: Boolean?): String {
        return UriNodeParser.resolveNaiveProtocol(type, protocol, proto, quic) ?: "https"
    }

    private fun headersValue(value: Any?): String? {
        return when (value) {
            null -> null
            is String -> value.trim().takeIf { it.isNotEmpty() }
            is Map<*, *> -> {
                val headers = JSONObject()
                value.forEach { (key, raw) ->
                    val headerKey = key?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: return@forEach
                    when (raw) {
                        is List<*> -> {
                            val values = JSONArray()
                            raw.mapNotNull(::scalarString)
                                .map { it.trim() }
                                .filter { it.isNotEmpty() }
                                .forEach { values.put(it) }
                            if (values.length() > 0) headers.put(headerKey, values)
                        }
                        else -> scalarString(raw)?.let { headerValue ->
                            headers.put(headerKey, headerValue)
                        }
                    }
                }
                headers.takeIf { it.length() > 0 }?.toString()
            }
            else -> value.toString().trim().takeIf { it.isNotEmpty() }
        }
    }

    private fun normalizeClashPluginName(plugin: String?): String? {
        val trimmed = plugin?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (trimmed.equals("obfs", ignoreCase = true)) "obfs-local" else trimmed
    }

    private fun escapeSip003(value: String): String = buildString(value.length) {
        for (ch in value) {
            if (ch == '\\' || ch == ';' || ch == '=') append('\\')
            append(ch)
        }
    }

    private fun pluginOptionsValue(rawPlugin: String?, value: Any?): String? {
        val isClashObfs = rawPlugin?.trim().equals("obfs", ignoreCase = true)
        return when (value) {
            null -> null
            is String -> value.trim().takeIf { it.isNotEmpty() }
            is Map<*, *> -> value.entries
                .mapNotNull { (key, raw) ->
                    val rawKey = key?.toString()?.trim()?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                    val mappedKey = if (isClashObfs) {
                        when (rawKey.lowercase()) {
                            "mode" -> "obfs"
                            "host" -> "obfs-host"
                            else -> rawKey
                        }
                    } else rawKey
                    val optionKey = escapeSip003(mappedKey)
                    when (raw) {
                        null -> null
                        is Boolean -> if (raw) optionKey else null
                        else -> {
                            val optionValue = raw.toString().trim()
                            when {
                                optionValue.isEmpty() -> optionKey
                                optionKey.equals("tls", ignoreCase = true) && optionValue.equals("false", ignoreCase = true) -> null
                                optionKey.equals("tls", ignoreCase = true) && optionValue.equals("true", ignoreCase = true) -> optionKey
                                else -> "$optionKey=${escapeSip003(optionValue)}"
                            }
                        }
                    }
                }
                .takeIf { it.isNotEmpty() }
                ?.joinToString(";")
            else -> value.toString().trim().takeIf { it.isNotEmpty() }
        }
    }
}
