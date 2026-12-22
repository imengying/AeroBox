package com.aerobox.core.subscription

import com.aerobox.core.config.XhttpOptions
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.normalizeTlsFingerprint
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.floor

internal data class NodeParseBatch(
    val nodes: List<ProxyNode>,
    val diagnostics: ParseDiagnostics = ParseDiagnostics()
)

/**
 * Maps canonical sing-box JSON outbounds (from Rust `aerobox-subscription` or
 * `OutboundConfigBuilder`) into Room [ProxyNode] entities.
 */
internal object JsonNodeParser {

    internal fun parseJsonContent(content: String): NodeParseBatch {
        return runCatching {
            val trimmed = content.trimStart()
            when {
                trimmed.startsWith("[") -> parseJsonArray(JSONArray(trimmed))
                trimmed.startsWith("{") -> {
                    val obj = JSONObject(trimmed)
                    when {
                        obj.has("outbounds") -> parseJsonArray(obj.getJSONArray("outbounds"))
                        else -> parseJsonArray(JSONArray().put(obj))
                    }
                }
                else -> NodeParseBatch(
                    nodes = emptyList(),
                    diagnostics = ParseDiagnostics().withIgnored("invalid_json_content")
                )
            }
        }.getOrDefault(
            NodeParseBatch(
                nodes = emptyList(),
                diagnostics = ParseDiagnostics().withIgnored("invalid_json_content")
            )
        )
    }

    internal fun parseJsonArray(array: JSONArray): NodeParseBatch {
        val result = mutableListOf<ProxyNode>()
        var diagnostics = ParseDiagnostics()
        for (index in 0 until array.length()) {
            val obj = array.optJSONObject(index)
            if (obj == null) {
                diagnostics = diagnostics.withIgnored("invalid_json_item")
                continue
            }
            when (val mapped = mapCanonicalOutbound(obj)) {
                is MapResult.Success -> result += mapped.node
                is MapResult.Ignored -> diagnostics = diagnostics.withIgnored(mapped.reason)
            }
        }
        return NodeParseBatch(nodes = result, diagnostics = diagnostics)
    }

    private sealed interface MapResult {
        data class Success(val node: ProxyNode) : MapResult
        data class Ignored(val reason: String) : MapResult
    }

    private fun mapCanonicalOutbound(obj: JSONObject): MapResult {
        val typeRaw = obj.optString("type", "").lowercase()
        val type = when (typeRaw) {
            "shadowsocks" -> {
                val method = obj.optString("method", "")
                if (method.startsWith("2022-")) ProxyType.SHADOWSOCKS_2022 else ProxyType.SHADOWSOCKS
            }
            "vmess" -> ProxyType.VMESS
            "vless" -> ProxyType.VLESS
            "trojan" -> ProxyType.TROJAN
            "anytls" -> ProxyType.ANYTLS
            "hysteria2" -> ProxyType.HYSTERIA2
            "tuic" -> ProxyType.TUIC
            "tsubasa" -> ProxyType.TSUBASA
            "naive" -> ProxyType.NAIVE
            "socks" -> ProxyType.SOCKS
            "http" -> ProxyType.HTTP
            else -> return MapResult.Ignored("unsupported_json_type")
        }

        val server = nonBlankString(obj, "server") ?: return MapResult.Ignored("missing_json_endpoint")
        val serverPorts = commaJoined(obj.opt("server_ports"))
        val port = when {
            obj.has("server_port") -> parseExactPort(obj.opt("server_port"))
                ?: return MapResult.Ignored("invalid_node_option:server_port")
            type == ProxyType.HYSTERIA2 -> firstPortFromList(serverPorts)
            type == ProxyType.NAIVE -> 443
            else -> null
        } ?: return MapResult.Ignored("missing_json_endpoint")

        val upMbps = if (type == ProxyType.HYSTERIA2 && obj.has("up_mbps") && !obj.isNull("up_mbps")) {
            parseNonNegativeExactInt(obj.opt("up_mbps"))
                ?: return MapResult.Ignored("unrepresentable_bandwidth")
        } else null
        val downMbps = if (type == ProxyType.HYSTERIA2 && obj.has("down_mbps") && !obj.isNull("down_mbps")) {
            parseNonNegativeExactInt(obj.opt("down_mbps"))
                ?: return MapResult.Ignored("unrepresentable_bandwidth")
        } else null

        val tlsObject = obj.optJSONObject("tls")
        val realityObject = tlsObject?.optJSONObject("reality")
        val utlsObject = tlsObject?.optJSONObject("utls")
        val echObject = tlsObject?.optJSONObject("ech")
        val transport = obj.optJSONObject("transport")
        val multiplex = obj.optJSONObject("multiplex")
        val brutal = multiplex?.optJSONObject("brutal")
        val muxMaxConnections = readOptionalInt(multiplex, "max_connections")
            ?: return MapResult.Ignored("invalid_node_option:multiplex.max_connections")
        val muxMinStreams = readOptionalInt(multiplex, "min_streams")
            ?: return MapResult.Ignored("invalid_node_option:multiplex.min_streams")
        val muxMaxStreams = readOptionalInt(multiplex, "max_streams")
            ?: return MapResult.Ignored("invalid_node_option:multiplex.max_streams")
        val muxBrutalUpMbps = readOptionalInt(brutal, "up_mbps")
            ?: return MapResult.Ignored("invalid_node_option:multiplex.brutal.up_mbps")
        val muxBrutalDownMbps = readOptionalInt(brutal, "down_mbps")
            ?: return MapResult.Ignored("invalid_node_option:multiplex.brutal.down_mbps")
        val obfsObject = obj.optJSONObject("obfs")
        val headersObject = obj.optJSONObject("headers")
        val wsMaxEarlyData = readOptionalInt(transport, "max_early_data")
            ?: return MapResult.Ignored("invalid_node_option:transport.max_early_data")
        val obfsMinPacketSize = if (type == ProxyType.HYSTERIA2) {
            readOptionalInt(obfsObject, "min_packet_size")
                ?: return MapResult.Ignored("invalid_node_option:obfs.min_packet_size")
        } else OptionalInt(null)
        val obfsMaxPacketSize = if (type == ProxyType.HYSTERIA2) {
            readOptionalInt(obfsObject, "max_packet_size")
                ?: return MapResult.Ignored("invalid_node_option:obfs.max_packet_size")
        } else OptionalInt(null)
        val anytlsMinIdleSession = if (type == ProxyType.ANYTLS) {
            readOptionalInt(obj, "min_idle_session")
                ?: return MapResult.Ignored("invalid_node_option:min_idle_session")
        } else OptionalInt(null)
        val tsubasaPaths = if (type == ProxyType.TSUBASA) {
            readOptionalInt(obj, "paths")
                ?: return MapResult.Ignored("invalid_node_option:paths")
        } else OptionalInt(null)
        val naiveInsecureConcurrency = if (type == ProxyType.NAIVE) {
            readOptionalInt(obj, "insecure_concurrency")
                ?: return MapResult.Ignored("invalid_node_option:insecure_concurrency")
        } else OptionalInt(null)
        val httpVersion = if (type == ProxyType.HTTP) {
            readOptionalInt(obj, "version")
                ?: return MapResult.Ignored("invalid_node_option:version")
        } else OptionalInt(null)

        val naiveProtocol = if (type == ProxyType.NAIVE) {
            if (optBoolean(obj, "quic") == true) "quic" else "https"
        } else null

        val transportType = when {
            naiveProtocol == "quic" -> "quic"
            transport != null -> nonBlankString(transport, "type")?.lowercase()
            else -> null
        }

        val xhttpExtra = if (transportType == "xhttp" && transport != null) {
            runCatching { XhttpOptions.extract(transport, extractHeaders = false).extra }
                .getOrElse { return MapResult.Ignored("invalid_node_option:transport") }
        } else null

        val (uotEnabled, uotVersion) = readUdpOverTcp(obj.opt("udp_over_tcp"))
        val fingerprint = when {
            utlsObject != null && !utlsObject.optBoolean("enabled", true) -> ""
            utlsObject != null -> normalizeTlsFingerprint(nonBlankString(utlsObject, "fingerprint") ?: "")
            else -> null
        }
        val realityEnabled = type != ProxyType.NAIVE && realityObject?.optBoolean("enabled", false) == true

        val name = listOf("name", "ps", "tag")
            .firstNotNullOfOrNull { key -> nonBlankString(obj, key) }
            ?: type.name

        val sni = if (type == ProxyType.TSUBASA) {
            nonBlankString(obj, "sni")
        } else {
            nonBlankString(tlsObject, "server_name")
        }

        val transportHost = firstNonBlank(
            commaJoined(transport?.opt("host")),
            extractHostHeader(transport?.optJSONObject("headers")),
            extractHostHeader(headersObject)
        )
        val transportPath = firstNonBlank(
            nonBlankString(transport, "path"),
            if (type == ProxyType.HTTP) nonBlankString(obj, "path") else null
        )
        val transportHeaders = firstNonBlank(
            nonEmptyJsonObject(transport?.optJSONObject("headers")),
            if (type == ProxyType.HTTP) nonEmptyJsonObject(headersObject) else null
        )

        return MapResult.Success(
            ProxyNode(
                name = name,
                type = type,
                server = server,
                port = port,
                network = nonBlankString(obj, "network"),
                bindInterface = nonBlankString(obj, "bind_interface"),
                connectTimeout = nonBlankString(obj, "connect_timeout"),
                tcpFastOpen = optBoolean(obj, "tcp_fast_open"),
                tcpMultiPath = optBoolean(obj, "tcp_multi_path"),
                udpFragment = optBoolean(obj, "udp_fragment"),
                networkStrategy = nonBlankString(obj, "network_strategy"),
                networkType = listOrScalarString(obj.opt("network_type")),
                fallbackNetworkType = listOrScalarString(obj.opt("fallback_network_type")),
                fallbackDelay = nonBlankString(obj, "fallback_delay"),
                disableTcpKeepAlive = optBoolean(obj, "disable_tcp_keep_alive"),
                tcpKeepAlive = nonBlankString(obj, "tcp_keep_alive"),
                tcpKeepAliveInterval = nonBlankString(obj, "tcp_keep_alive_interval"),
                uuid = nonBlankString(obj, "uuid"),
                globalPadding = optBoolean(obj, "global_padding"),
                authenticatedLength = optBoolean(obj, "authenticated_length"),
                password = exactNonEmptyString(obj, "password"),
                username = exactNonEmptyString(obj, "username"),
                method = nonBlankString(obj, "method"),
                flow = nonBlankString(obj, "flow"),
                vlessEncryption = if (type == ProxyType.VLESS) exactNonEmptyString(obj, "encryption") else null,
                security = if (type == ProxyType.VMESS) nonBlankString(obj, "security") else null,
                packetEncoding = if (type == ProxyType.VMESS || type == ProxyType.VLESS) {
                    nonBlankString(obj, "packet_encoding")
                } else null,
                transportType = transportType,
                transportHost = transportHost,
                transportPath = transportPath,
                transportMethod = nonBlankString(transport, "method"),
                transportHeaders = transportHeaders,
                transportIdleTimeout = nonBlankString(transport, "idle_timeout"),
                transportPingTimeout = nonBlankString(transport, "ping_timeout"),
                grpcPermitWithoutStream = optBoolean(transport, "permit_without_stream"),
                transportServiceName = nonBlankString(transport, "service_name"),
                wsMaxEarlyData = wsMaxEarlyData.value,
                wsEarlyDataHeaderName = nonBlankString(transport, "early_data_header_name"),
                xhttpMode = if (transportType == "xhttp") nonBlankString(transport, "mode") else null,
                xhttpHttpVersion = if (transportType == "xhttp") nonBlankString(transport, "http_version") else null,
                xhttpExtra = xhttpExtra,
                tls = tlsObject?.optBoolean("enabled", false) == true,
                sni = sni,
                alpn = commaJoined(tlsObject?.opt("alpn")),
                allowInsecure = tlsObject?.optBoolean("insecure", false) == true,
                tlsDisableSni = optBoolean(tlsObject, "disable_sni"),
                tlsHandshakeTimeout = nonBlankString(tlsObject, "handshake_timeout"),
                tlsMinVersion = nonBlankString(tlsObject, "min_version"),
                tlsMaxVersion = nonBlankString(tlsObject, "max_version"),
                tlsCipherSuites = listOrScalarString(tlsObject?.opt("cipher_suites")),
                tlsCurvePreferences = listOrScalarString(tlsObject?.opt("curve_preferences")),
                tlsCertificate = listOrScalarString(tlsObject?.opt("certificate")),
                tlsCertificatePath = nonBlankString(tlsObject, "certificate_path"),
                tlsCertificateSha256 = commaJoined(tlsObject?.opt("certificate_sha256")),
                tlsCertificateChainSha256 = commaJoined(tlsObject?.opt("certificate_chain_sha256")),
                tlsCertificatePublicKeySha256 = listOrScalarString(tlsObject?.opt("certificate_public_key_sha256")),
                tlsClientCertificate = exactListOrScalarString(tlsObject?.opt("client_certificate")),
                tlsClientCertificatePath = nonBlankString(tlsObject, "client_certificate_path"),
                tlsClientKey = exactListOrScalarString(tlsObject?.opt("client_key")),
                tlsClientKeyPath = nonBlankString(tlsObject, "client_key_path"),
                tlsFragment = optBoolean(tlsObject, "fragment"),
                tlsFragmentFallbackDelay = nonBlankString(tlsObject, "fragment_fallback_delay"),
                tlsRecordFragment = optBoolean(tlsObject, "record_fragment"),
                tlsKernelTx = optBoolean(tlsObject, "kernel_tx"),
                tlsKernelRx = optBoolean(tlsObject, "kernel_rx"),
                fingerprint = fingerprint,
                publicKey = if (realityEnabled) nonBlankString(realityObject, "public_key") else null,
                shortId = if (realityEnabled) nonBlankString(realityObject, "short_id") else null,
                echEnabled = optBoolean(echObject, "enabled"),
                echConfig = listOrScalarString(echObject?.opt("config")),
                echConfigPath = nonBlankString(echObject, "config_path"),
                echQueryServerName = nonBlankString(echObject, "query_server_name"),
                plugin = nonBlankString(obj, "plugin"),
                pluginOpts = nonBlankString(obj, "plugin_opts"),
                udpOverTcpEnabled = uotEnabled,
                udpOverTcpVersion = uotVersion,
                obfsType = if (type == ProxyType.HYSTERIA2) nonBlankString(obfsObject, "type") else null,
                obfsPassword = if (type == ProxyType.HYSTERIA2) exactNonEmptyString(obfsObject, "password") else null,
                obfsMinPacketSize = obfsMinPacketSize.value,
                obfsMaxPacketSize = obfsMaxPacketSize.value,
                serverPorts = serverPorts,
                hopInterval = nonBlankString(obj, "hop_interval"),
                hopIntervalMax = nonBlankString(obj, "hop_interval_max"),
                hysteria2DisableLossCompensation = if (type == ProxyType.HYSTERIA2) {
                    optBoolean(obj, "disable_loss_compensation")
                } else null,
                upMbps = upMbps,
                downMbps = downMbps,
                muxEnabled = optBoolean(multiplex, "enabled"),
                muxProtocol = nonBlankString(multiplex, "protocol"),
                muxMaxConnections = muxMaxConnections.value,
                muxMinStreams = muxMinStreams.value,
                muxMaxStreams = muxMaxStreams.value,
                muxPadding = optBoolean(multiplex, "padding"),
                muxBrutalEnabled = optBoolean(brutal, "enabled"),
                muxBrutalUpMbps = muxBrutalUpMbps.value,
                muxBrutalDownMbps = muxBrutalDownMbps.value,
                congestionControl = firstNonBlank(
                    nonBlankString(obj, "congestion_control"),
                    nonBlankString(obj, "quic_congestion_control")
                ),
                udpRelayMode = nonBlankString(obj, "udp_relay_mode"),
                udpOverStream = optBoolean(obj, "udp_over_stream"),
                zeroRttHandshake = optBoolean(obj, "zero_rtt_handshake"),
                heartbeat = nonBlankString(obj, "heartbeat"),
                anytlsIdleSessionCheckInterval = if (type == ProxyType.ANYTLS) {
                    nonBlankString(obj, "idle_session_check_interval")
                } else null,
                anytlsIdleSessionTimeout = if (type == ProxyType.ANYTLS) {
                    nonBlankString(obj, "idle_session_timeout")
                } else null,
                anytlsMinIdleSession = anytlsMinIdleSession.value,
                anytlsClientMetadata = if (type == ProxyType.ANYTLS) exactNonEmptyString(obj, "client_metadata") else null,
                anytlsDisableReuse = if (type == ProxyType.ANYTLS) optBoolean(obj, "disable_reuse") else null,
                tsubasaObfs = if (type == ProxyType.TSUBASA) optBoolean(obj, "obfs") else null,
                tsubasaObfsMode = if (type == ProxyType.TSUBASA) nonBlankString(obj, "obfs_mode") else null,
                tsubasaLook = if (type == ProxyType.TSUBASA) nonBlankString(obj, "look") else null,
                tsubasaFec = if (type == ProxyType.TSUBASA) optBoolean(obj, "fec") else null,
                tsubasaPaths = tsubasaPaths.value,
                tsubasaPq = if (type == ProxyType.TSUBASA) optBoolean(obj, "pq") else null,
                tsubasaHop = if (type == ProxyType.TSUBASA) nonBlankString(obj, "hop") else null,
                naiveProtocol = naiveProtocol,
                naiveExtraHeaders = if (type == ProxyType.NAIVE) nonEmptyJsonObject(obj.optJSONObject("extra_headers")) else null,
                naiveInsecureConcurrency = naiveInsecureConcurrency.value,
                naiveStreamReceiveWindow = if (type == ProxyType.NAIVE) nonBlankString(obj, "stream_receive_window") else null,
                naiveQuicSessionReceiveWindow = if (type == ProxyType.NAIVE) nonBlankString(obj, "quic_session_receive_window") else null,
                httpVersion = httpVersion.value,
                httpDisableVersionFallback = if (type == ProxyType.HTTP) optBoolean(obj, "disable_version_fallback") else null,
                httpIdleTimeout = if (type == ProxyType.HTTP) nonBlankString(obj, "idle_timeout") else null,
                httpPingTimeout = if (type == ProxyType.HTTP) nonBlankString(obj, "ping_timeout") else null
            )
        )
    }

    private fun readUdpOverTcp(raw: Any?): Pair<Boolean?, Int?> = when (raw) {
        is Boolean -> raw to null
        is JSONObject -> {
            val enabled = optBoolean(raw, "enabled")
            if (enabled == false) false to null
            else {
                val version = optInt(raw, "version")
                (enabled ?: (version != null).takeIf { it }) to version
            }
        }
        else -> null to null
    }

    private fun exactNonEmptyString(obj: JSONObject?, key: String): String? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key) as? String ?: return null
        return raw.takeIf { it.isNotEmpty() }
    }

    private fun nonBlankString(obj: JSONObject?, key: String): String? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key)
        if (raw is JSONObject || raw is JSONArray || raw is Boolean) return null
        return raw?.toString()?.trim()?.takeIf { it.isNotEmpty() }
    }

    private fun optBoolean(obj: JSONObject?, key: String): Boolean? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return null
        return obj.opt(key) as? Boolean
    }

    private data class OptionalInt(val value: Int?)

    /** Returns `null` only when the key is present with a non-Int value. */
    private fun readOptionalInt(obj: JSONObject?, key: String): OptionalInt? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return OptionalInt(null)
        return optInt(obj, key)?.let(::OptionalInt)
    }

    private fun optInt(obj: JSONObject?, key: String): Int? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return null
        val value = obj.opt(key) as? Number ?: return null
        val d = value.toDouble()
        return if (d.isFinite() && d == floor(d) && d in Int.MIN_VALUE.toDouble()..Int.MAX_VALUE.toDouble()) {
            d.toInt()
        } else null
    }

    private fun parseNonNegativeExactInt(raw: Any?): Int? {
        val number = raw as? Number ?: return null
        val d = number.toDouble()
        return if (d.isFinite() && d >= 0.0 && d <= Int.MAX_VALUE.toDouble() && d == floor(d)) {
            d.toInt()
        } else null
    }

    private fun parseExactPort(raw: Any?): Int? = when (raw) {
        is Number -> {
            val d = raw.toDouble()
            if (d.isFinite() && d == floor(d) && d in 1.0..65535.0) d.toInt() else null
        }
        is String -> raw.trim().toIntOrNull()?.takeIf { it in 1..65535 }
        else -> null
    }

    private fun firstPortFromList(serverPorts: String?): Int? {
        val first = serverPorts?.substringBefore(',')?.substringBefore(':')?.substringBefore('-') ?: return null
        return first.trim().toIntOrNull()?.takeIf { it in 1..65535 }
    }

    private fun commaJoined(raw: Any?): String? = when (raw) {
        null, JSONObject.NULL -> null
        is JSONArray -> buildList {
            for (i in 0 until raw.length()) {
                val item = raw.opt(i)
                if (item != null && item != JSONObject.NULL && item !is JSONObject && item !is JSONArray) {
                    item.toString().trim().takeIf { it.isNotEmpty() }?.let(::add)
                }
            }
        }.takeIf { it.isNotEmpty() }?.joinToString(",")
        is JSONObject -> null
        else -> raw.toString().trim().takeIf { it.isNotEmpty() }
    }

    private fun listOrScalarString(raw: Any?): String? = when (raw) {
        null, JSONObject.NULL -> null
        is JSONArray -> buildList {
            for (i in 0 until raw.length()) {
                val item = raw.opt(i)
                if (item != null && item != JSONObject.NULL && item !is JSONObject && item !is JSONArray) {
                    item.toString().trim().takeIf { it.isNotEmpty() }?.let(::add)
                }
            }
        }.takeIf { it.isNotEmpty() }?.joinToString("\n")
        is JSONObject -> null
        else -> raw.toString().trim().takeIf { it.isNotEmpty() }
    }

    private fun exactListOrScalarString(raw: Any?): String? = when (raw) {
        null, JSONObject.NULL -> null
        is JSONArray -> buildList {
            for (i in 0 until raw.length()) {
                (raw.opt(i) as? String)?.takeIf { it.isNotEmpty() }?.let(::add)
            }
        }.takeIf { it.isNotEmpty() }?.joinToString("\n")
        is String -> raw.takeIf { it.isNotEmpty() }
        else -> null
    }

    private fun nonEmptyJsonObject(obj: JSONObject?): String? =
        obj?.takeIf { it.length() > 0 }?.toString()

    private fun extractHostHeader(headers: JSONObject?): String? = firstNonBlank(
        commaJoined(headers?.opt("Host")),
        commaJoined(headers?.opt("host"))
    )

    private fun firstNonBlank(vararg values: String?): String? =
        values.firstOrNull { !it.isNullOrBlank() }?.trim()?.takeIf { it.isNotEmpty() }
}
