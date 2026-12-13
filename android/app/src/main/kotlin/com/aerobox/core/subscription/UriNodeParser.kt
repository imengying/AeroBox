package com.aerobox.core.subscription

import android.net.Uri
import android.util.Base64
import androidx.core.net.toUri
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.normalizeTlsFingerprint
import com.aerobox.data.model.supportedProxyNetworks
import com.aerobox.data.model.supportedProxyTransports
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.Locale

/**
 * URI-based proxy node parsers and shared parsing helpers.
 *
 * Extracted from [SubscriptionParser] for maintainability.
 */
internal object UriNodeParser {

    private val portPattern = Regex("""\d{1,5}""")
    private val base64DecodeFlags = intArrayOf(
        Base64.DEFAULT,
        Base64.NO_WRAP,
        Base64.NO_WRAP or Base64.URL_SAFE,
        Base64.URL_SAFE
    )

    internal fun parseUriList(content: String): NodeParseBatch {
        val nodes = mutableListOf<ProxyNode>()
        var diagnostics = ParseDiagnostics()
        content
            .lineSequence()
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .forEach { uri ->
                when (val result = parseUriNode(uri)) {
                    is UriParseResult.Success -> nodes += result.node
                    is UriParseResult.Ignored -> diagnostics = diagnostics.withIgnored(result.reason)
                }
            }
        return NodeParseBatch(nodes = nodes, diagnostics = diagnostics)
    }

    internal sealed interface UriParseResult {
        data class Success(val node: ProxyNode) : UriParseResult
        data class Ignored(val reason: String) : UriParseResult
    }

    internal fun parseUriNode(uri: String): UriParseResult {
        return runCatching {
            val reasonPrefix = when {
                uri.startsWith("ss://", ignoreCase = true) -> "invalid_or_unsupported_shadowsocks_uri"
                uri.startsWith("vmess://", ignoreCase = true) -> "invalid_or_unsupported_vmess_uri"
                uri.startsWith("vless://", ignoreCase = true) -> "invalid_or_unsupported_vless_uri"
                uri.startsWith("trojan://", ignoreCase = true) -> "invalid_or_unsupported_trojan_uri"
                uri.startsWith("anytls://", ignoreCase = true) -> "invalid_or_unsupported_anytls_uri"
                uri.startsWith("hysteria2://", ignoreCase = true) || uri.startsWith("hy2://", ignoreCase = true) ->
                    "invalid_or_unsupported_hysteria2_uri"
                uri.startsWith("tuic://", ignoreCase = true) -> "invalid_or_unsupported_tuic_uri"
                uri.startsWith("naive+https://", ignoreCase = true) ||
                    uri.startsWith("naive+quic://", ignoreCase = true) ||
                    uri.startsWith("naive://", ignoreCase = true) -> "invalid_or_unsupported_naive_uri"
                uri.startsWith("socks://", ignoreCase = true) ||
                    uri.startsWith("socks5://", ignoreCase = true) -> "invalid_or_unsupported_socks_uri"
                uri.startsWith("http://", ignoreCase = true) || uri.startsWith("https://", ignoreCase = true) ->
                    "invalid_or_unsupported_http_uri"
                else -> return UriParseResult.Ignored("unsupported_uri_scheme")
            }
            val optionType = when (uri.substringBefore("://").lowercase()) {
                "ss" -> ProxyType.SHADOWSOCKS
                "vmess" -> ProxyType.VMESS
                "trojan" -> ProxyType.TROJAN
                "anytls" -> ProxyType.ANYTLS
                "hysteria2", "hy2" -> ProxyType.HYSTERIA2
                "tuic" -> ProxyType.TUIC
                "naive", "naive+https", "naive+quic" -> ProxyType.NAIVE
                "socks", "socks5" -> ProxyType.SOCKS
                "http", "https" -> ProxyType.HTTP
                "vless" -> ProxyType.VLESS
                else -> null
            }
            val params = parseUriParams(uri.substringBefore('#').substringAfter('?', ""))
            UnsupportedNodeOptions.find(optionType, params)?.let {
                return UriParseResult.Ignored("unsupported_node_option:$it")
            }
            val importedOptions = try {
                ImportedNodeOptions.read(optionType, params, ImportedNodeOptions.Format.URI)
            } catch (error: ImportedNodeOptions.InvalidField) {
                return UriParseResult.Ignored("invalid_node_option:${error.field}")
            }
            val node = when {
                uri.startsWith("ss://", ignoreCase = true) -> parseShadowsocksUri(uri)
                uri.startsWith("vmess://", ignoreCase = true) -> parseVmessUri(uri)
                uri.startsWith("vless://", ignoreCase = true) -> parseVlessUri(uri)
                uri.startsWith("trojan://", ignoreCase = true) -> parseTrojanUri(uri)
                uri.startsWith("anytls://", ignoreCase = true) -> parseAnyTlsUri(uri)
                uri.startsWith("hysteria2://", ignoreCase = true) || uri.startsWith("hy2://", ignoreCase = true) -> parseHysteria2Uri(uri)
                uri.startsWith("tuic://", ignoreCase = true) -> parseTuicUri(uri)
                uri.startsWith("naive+https://", ignoreCase = true) ||
                    uri.startsWith("naive+quic://", ignoreCase = true) ||
                    uri.startsWith("naive://", ignoreCase = true) -> parseNaiveUri(uri)
                uri.startsWith("socks://", ignoreCase = true) ||
                    uri.startsWith("socks5://", ignoreCase = true) -> parseSocksUri(uri)
                uri.startsWith("http://", ignoreCase = true) -> parseHttpProxyUri(uri)
                uri.startsWith("https://", ignoreCase = true) -> parseHttpProxyUri(uri)
                else -> null
            }
            if (node != null) UriParseResult.Success(importedOptions.applyTo(node)) else UriParseResult.Ignored(reasonPrefix)
        }.getOrElse { error ->
            UriParseResult.Ignored(if (error is ImportedNodeOptions.InvalidField) "invalid_node_option:${error.field}" else "uri_parse_exception")
        }
    }

    internal fun parseShadowsocksUri(uri: String): ProxyNode? {
        val raw = if (uri.startsWith("ss://", ignoreCase = true)) uri.substring(5) else uri
        val mainAndQuery = raw.substringBefore('#')
        val name = decodeName(raw.substringAfter('#', "Shadowsocks"))
        val params = parseUriParams(mainAndQuery.substringAfter('?', ""))
        val pluginSpec = parseShadowsocksPlugin(params["plugin"])
        if (pluginSpec.first.equals("shadow-tls", ignoreCase = true)) return null

        val core = mainAndQuery.substringBefore('?')
        val normalizedCore = if (core.contains('@')) {
            val user = core.substringBefore('@')
            val hostPart = core.substringAfter('@')
            val decodedUser = if (user.contains(':')) user else tryBase64Decode(user)
            "$decodedUser@$hostPart"
        } else {
            tryBase64Decode(core)
        }

        val separatorIndex = normalizedCore.lastIndexOf('@')
        if (separatorIndex <= 0 || separatorIndex >= normalizedCore.lastIndex) return null

        val credentials = normalizedCore.substring(0, separatorIndex)
        val endpoint = normalizedCore.substring(separatorIndex + 1)
        val method = credentials.substringBefore(':').takeIf { it.isNotBlank() } ?: return null
        val password = credentials.substringAfter(':', "").takeIf { it.isNotBlank() } ?: return null
        val (server, port) = parseServerPort(endpoint) ?: return null

        return ProxyNode(
            name = name,
            type = if (method.startsWith("2022-")) ProxyType.SHADOWSOCKS_2022 else ProxyType.SHADOWSOCKS,
            server = server,
            port = port,
            password = password,
            method = method,
            network = normalizeEnabledNetwork(params["network"]),
            plugin = pluginSpec.first,
            pluginOpts = pluginSpec.second
        ).withUriSharedOptions(params)
    }

    internal fun parseVmessUri(uri: String): ProxyNode? {
        val payload = if (uri.startsWith("vmess://", ignoreCase = true)) uri.substring(8) else uri
        val decoded = tryBase64Decode(payload)
        if (decoded.isBlank()) return null
        val json = JSONObject(decoded)
        if (UnsupportedNodeOptions.find(ProxyType.VMESS, json) != null) return null

        val name = json.optString("ps", "VMess")
        val server = json.optString("add").ifBlank { return null }
        val port = json.optString("port").toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
        val rawTransport = json.optString("net", "tcp")
        val transportType = resolveTransportType(
            rawNetwork = rawTransport,
            headerType = json.optString("type").ifBlank { null }
        )
        if (rawTransport.isNotBlank() && rawTransport.lowercase() != "tcp" && transportType == null) {
            return null
        }
        val rawPath = json.optString("path").ifBlank { null }
        val importedOptions = ImportedNodeOptions.read(ProxyType.VMESS, json, ImportedNodeOptions.Format.JSON)

        return importedOptions.applyTo(ProxyNode(
            name = name,
            type = ProxyType.VMESS,
            server = server,
            port = port,
            uuid = json.optString("id").ifBlank { null },
            globalPadding = parseBooleanOrNull(
                json.optString("global_padding"),
                json.optString("globalPadding")
            ),
            authenticatedLength = parseBooleanOrNull(
                json.optString("authenticated_length"),
                json.optString("authenticatedLength")
            ),
            security = json.optString("scy", json.optString("security", "auto")),
            transportType = transportType,
            tls = json.optString("tls").equals("tls", true),
            sni = json.optString("sni").ifBlank { null },
            transportHost = json.optString("host").ifBlank { null },
            transportPath = if (transportType == "grpc") null else rawPath,
            transportServiceName = json.optString("serviceName", json.optString("service_name", ""))
                .ifBlank { if (transportType == "grpc") rawPath else null },
            alpn = json.optString("alpn").ifBlank { null },
            fingerprint = normalizeTlsFingerprint(
                firstNonBlank(
                    json.optString("fp").ifBlank { null },
                    json.optString("fingerprint").ifBlank { null }
                )
            ),
            packetEncoding = firstNonBlank(
                json.optString("packetEncoding").ifBlank { null },
                json.optString("packet-encoding").ifBlank { null },
                json.optString("packet_encoding").ifBlank { null }
            ),
            allowInsecure = jsonInsecureEnabled(json)
        ))
    }

    internal fun parseVlessUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val userInfo = extractUserInfo(parsed) ?: return null
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: return null
        val params = parseUriParams(parsed.encodedQuery)
        val rawTransport = firstNonBlank(params["type"], params["network"])
        val transportType = resolveTransportType(rawTransport)
        if (rawTransport != null && rawTransport.lowercase() != "tcp" && transportType == null) return null

        return ProxyNode(
            name = parsed.fragment ?: "VLESS",
            type = ProxyType.VLESS,
            server = server,
            port = port,
            uuid = userInfo,
            flow = params["flow"],
            security = params["security"],
            transportType = transportType,
            tls = params["security"].equals("tls", true) || params["security"].equals("reality", true),
            sni = params["sni"],
            transportHost = firstNonBlank(params["host"], params["authority"]),
            transportPath = if (transportType == "grpc") {
                null
            } else {
                params["path"]
            },
            transportServiceName = firstNonBlank(
                params["serviceName"],
                params["service_name"],
                if (transportType == "grpc") params["path"] else null
            ),
            alpn = params["alpn"],
            fingerprint = normalizeTlsFingerprint(params["fp"]),
            publicKey = firstNonBlank(params["pbk"], params["public-key"], params["public_key"]),
            shortId = firstNonBlank(params["sid"], params["short-id"], params["short_id"]),
            packetEncoding = firstNonBlank(
                params["packetEncoding"],
                params["packet-encoding"],
                params["packet_encoding"]
            ),
            allowInsecure = parseBooleanField(
                params["allowInsecure"],
                params["insecure"]
            )
        )
            .withUriTransportOptions(params)
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun parseTrojanUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: return null
        val params = parseUriParams(parsed.encodedQuery)
        val rawTransport = firstNonBlank(params["type"], params["network"])
        val transportType = resolveTransportType(rawTransport)
        if (rawTransport != null && rawTransport.lowercase() != "tcp" && transportType == null) return null

        val security = params["security"]?.lowercase()
        val isReality = security == "reality"

        return ProxyNode(
            name = parsed.fragment ?: "Trojan",
            type = ProxyType.TROJAN,
            server = server,
            port = port,
            password = extractUserInfo(parsed),
            tls = true,
            sni = params["sni"],
            transportType = transportType,
            transportHost = firstNonBlank(params["host"], params["authority"]),
            transportPath = if (transportType == "grpc") {
                null
            } else {
                params["path"]
            },
            transportServiceName = firstNonBlank(
                params["serviceName"],
                params["service_name"],
                if (transportType == "grpc") params["path"] else null
            ),
            alpn = params["alpn"],
            fingerprint = normalizeTlsFingerprint(firstNonBlank(params["fp"], params["fingerprint"])),
            publicKey = if (isReality) firstNonBlank(params["pbk"], params["public-key"], params["public_key"]) else null,
            shortId = if (isReality) firstNonBlank(params["sid"], params["short-id"], params["short_id"]) else null,
            allowInsecure = parseBooleanField(
                params["allowInsecure"],
                params["insecure"]
            )
        )
            .withUriTransportOptions(params)
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun parseHysteria2Uri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val endpoint = parseTlsUriEndpoint(
            decodeName(parsed.encodedAuthority?.substringAfterLast('@') ?: return null),
            allowPortHopping = true
        ) ?: return null
        val params = parseUriParams(parsed.encodedQuery)

        return ProxyNode(
            name = parsed.fragment ?: "Hysteria2",
            type = ProxyType.HYSTERIA2,
            server = endpoint.server,
            port = endpoint.port,
            password = extractUserInfo(parsed),
            network = normalizeEnabledNetwork(params["network"]),
            tls = true,
            sni = params["sni"],
            alpn = params["alpn"],
            obfsType = params["obfs"],
            obfsPassword = firstNonBlank(params["obfs-password"], params["obfs_password"]),
            serverPorts = firstNonBlank(
                endpoint.serverPorts,
                params["mport"],
                params["server_ports"],
                params["server-ports"],
                params["ports"]
            ),
            hopInterval = firstNonBlank(params["hop_interval"], params["hop-interval"]),
            upMbps = parseIntField(params["up_mbps"], params["upmbps"]),
            downMbps = parseIntField(params["down_mbps"], params["downmbps"]),
            brutalDebug = parseBooleanOrNull(params["brutal_debug"], params["brutal-debug"]),
            allowInsecure = parseBooleanField(
                params["allowInsecure"],
                params["insecure"]
            )
        )
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun parseAnyTlsUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val endpoint = parseTlsUriEndpoint(
            decodeName(parsed.encodedAuthority?.substringAfterLast('@') ?: return null),
            allowPortHopping = false
        ) ?: return null
        val password = extractUserInfo(parsed)?.takeIf { it.isNotBlank() } ?: return null
        val params = parseUriParams(parsed.encodedQuery)

        return ProxyNode(
            name = parsed.fragment ?: "AnyTLS",
            type = ProxyType.ANYTLS,
            server = endpoint.server,
            port = endpoint.port,
            password = password,
            network = normalizeEnabledNetwork(params["network"]),
            tls = true,
            sni = firstNonBlank(
                params["sni"],
                params["peer"],
                params["server_name"],
                params["servername"]
            )
        )
            .withUriAnyTlsOptions(params)
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun ProxyNode.withUriAnyTlsOptions(params: Map<String, String>): ProxyNode = copy(
        anytlsIdleSessionCheckInterval = firstNonBlank(
            params["idle_session_check_interval"],
            params["idle-session-check-interval"]
        ) ?: anytlsIdleSessionCheckInterval,
        anytlsIdleSessionTimeout = firstNonBlank(
            params["idle_session_timeout"],
            params["idle-session-timeout"]
        ) ?: anytlsIdleSessionTimeout,
        anytlsMinIdleSession = parseIntField(
            params["min_idle_session"],
            params["min-idle-session"]
        ) ?: anytlsMinIdleSession
    )

    internal fun parseTuicUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: return null
        val params = parseUriParams(parsed.encodedQuery)

        val userInfo = extractUserInfo(parsed).orEmpty()
        val uuid = userInfo.substringBefore(':', userInfo)
        val password = userInfo.substringAfter(':', "")

        return ProxyNode(
            name = parsed.fragment ?: "TUIC",
            type = ProxyType.TUIC,
            server = server,
            port = port,
            uuid = uuid.ifBlank { null },
            password = password.ifBlank { null },
            network = normalizeEnabledNetwork(params["network"]),
            tls = true,
            sni = params["sni"],
            alpn = params["alpn"],
            congestionControl = firstNonBlank(
                params["congestion_control"],
                params["congestion-control"]
            ),
            udpRelayMode = firstNonBlank(
                params["udp_relay_mode"],
                params["udp-relay-mode"]
            ),
            udpOverStream = parseBooleanOrNull(params["udp_over_stream"], params["udp-over-stream"]),
            zeroRttHandshake = parseBooleanOrNull(
                params["zero_rtt_handshake"],
                params["zero-rtt-handshake"],
                params["0rtt"]
            ),
            heartbeat = firstNonBlank(params["heartbeat"], params["tuic-heartbeat"], params["tuic_heartbeat"]),
            allowInsecure = parseBooleanField(
                params["allowInsecure"],
                params["insecure"]
            )
        )
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun parseNaiveUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: 443
        val params = parseUriParams(parsed.encodedQuery)
        val protocol = resolveNaiveProtocol(
            parsed.scheme,
            params["protocol"],
            params["proto"],
            parseBooleanOrNull(params["quic"])
        ) ?: return null
        val userInfo = extractUserInfo(parsed)
        val username = userInfo?.substringBefore(':', userInfo)?.ifBlank { null }
        val password = userInfo?.substringAfter(':', "")?.ifBlank { null }

        return ProxyNode(
            name = parsed.fragment ?: "Naive",
            type = ProxyType.NAIVE,
            server = server,
            port = port,
            username = username,
            password = password,
            tls = true,
            sni = params["sni"],
            transportType = if (protocol == "quic") "quic" else null,
            congestionControl = firstNonBlank(
                params["quic-congestion-control"],
                params["quic_congestion_control"]
            ),
            naiveProtocol = protocol,
            naiveExtraHeaders = firstNonBlank(
                params["extra-headers"],
                params["extra_headers"]
            ),
            naiveStreamReceiveWindow = firstNonBlank(
                params["stream-receive-window"],
                params["stream_receive_window"]
            ),
            naiveQuicSessionReceiveWindow = firstNonBlank(
                params["quic-session-receive-window"],
                params["quic_session_receive_window"]
            ),
            tlsCertificate = firstNonBlank(params["cert"], params["certificate"]),
            tlsCertificatePath = firstNonBlank(
                params["certificate-path"],
                params["certificate_path"]
            ),
            echEnabled = parseBooleanOrNull(
                params["ech"],
                params["ech-enabled"],
                params["ech_enabled"]
            ),
            echConfig = firstNonBlank(
                params["ech-config"],
                params["ech_config"]
            ),
            echConfigPath = firstNonBlank(
                params["ech-config-path"],
                params["ech_config_path"]
            ),
            echQueryServerName = firstNonBlank(
                params["ech-query-server-name"],
                params["ech_query_server_name"]
            )
        )
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun parseSocksUri(uri: String): ProxyNode? {
        val normalized = "socks://${uri.substringAfter("://")}"
        val parsed = normalized.toUri()
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: return null
        val userInfo = extractUserInfo(parsed)
        val username = userInfo?.substringBefore(':', userInfo)
        val password = userInfo?.substringAfter(':', "")?.ifBlank { null }

        return ProxyNode(
            name = parsed.fragment ?: "SOCKS5",
            type = ProxyType.SOCKS,
            server = server,
            port = port,
            username = username,
            password = password,
            socksVersion = "5"
        ).withUriSharedOptions(parseUriParams(parsed.encodedQuery))
    }

    internal fun parseHttpProxyUri(uri: String): ProxyNode? {
        val parsed = uri.toUri()
        val server = parsed.host ?: return null
        val port = parsed.port.takeIf { it > 0 } ?: return null
        val path = parsed.path.orEmpty()
        val params = parseUriParams(parsed.encodedQuery)
        val userInfo = extractUserInfo(parsed)
        val username = userInfo?.substringBefore(':', userInfo)
        val password = userInfo?.substringAfter(':', "")?.ifBlank { null }
        val useTls = uri.startsWith("https://", ignoreCase = true)

        return ProxyNode(
            name = parsed.fragment ?: "HTTP",
            type = ProxyType.HTTP,
            server = server,
            port = port,
            username = username,
            password = password,
            network = normalizeEnabledNetwork(params["network"]),
            tls = useTls,
            sni = firstNonBlank(params["sni"], params["server_name"], params["servername"]),
            transportHost = params["host"],
            transportPath = path.takeIf { it.isNotBlank() && it != "/" }
        )
            .withUriTlsOptions(params)
            .withUriSharedOptions(params)
    }

    internal fun ProxyNode.withUriTransportOptions(params: Map<String, String>): ProxyNode {
        return copy(
            wsEarlyDataHeaderName = uriStringParam(
                params,
                "eh",
                "early_data_header_name",
                "ws_early_data_header_name"
            ) ?: wsEarlyDataHeaderName,
            transportMethod = uriStringParam(params, "method", "transport_method", "transport-method")
                ?: transportMethod,
            transportHeaders = uriStringParam(params, "headers", "transport_headers", "transport-headers")
                ?: transportHeaders,
            transportIdleTimeout = uriStringParam(params, "idle_timeout", "idle-timeout")
                ?: transportIdleTimeout,
            transportPingTimeout = uriStringParam(params, "ping_timeout", "ping-timeout")
                ?: transportPingTimeout,
            grpcPermitWithoutStream = uriBooleanParam(
                params,
                "grpc_permit_without_stream",
                "grpc-permit-without-stream",
                "permit_without_stream",
                "permit-without-stream"
            ) ?: grpcPermitWithoutStream
        )
    }

    internal fun ProxyNode.withUriSharedOptions(params: Map<String, String>): ProxyNode {
        return copy(
            bindInterface = uriStringParam(params, "bind_interface", "bind-interface", "interface_name", "interface-name")
                ?: bindInterface,
            connectTimeout = uriStringParam(params, "connect_timeout", "connect-timeout") ?: connectTimeout,
            tcpFastOpen = uriBooleanParam(params, "tcp_fast_open", "tcp-fast-open", "tfo") ?: tcpFastOpen,
            tcpMultiPath = uriBooleanParam(params, "tcp_multi_path", "tcp-multi-path", "tmp") ?: tcpMultiPath,
            udpFragment = uriBooleanParam(params, "udp_fragment", "udp-fragment") ?: udpFragment,
            networkStrategy = uriStringParam(params, "network_strategy", "network-strategy") ?: networkStrategy,
            networkType = uriStringParam(params, "network_type", "network-type") ?: networkType,
            fallbackNetworkType = uriStringParam(params, "fallback_network_type", "fallback-network-type")
                ?: fallbackNetworkType,
            fallbackDelay = uriStringParam(params, "fallback_delay", "fallback-delay") ?: fallbackDelay,
            disableTcpKeepAlive = uriBooleanParam(
                params,
                "disable_tcp_keep_alive",
                "disable-tcp-keep-alive"
            ) ?: disableTcpKeepAlive,
            tcpKeepAlive = uriStringParam(params, "tcp_keep_alive", "tcp-keep-alive") ?: tcpKeepAlive,
            tcpKeepAliveInterval = uriStringParam(
                params,
                "tcp_keep_alive_interval",
                "tcp-keep-alive-interval"
            ) ?: tcpKeepAliveInterval,
            muxEnabled = uriBooleanParam(params, "mux", "smux", "multiplex", "mux_enabled", "smux_enabled")
                ?: muxEnabled
        )
    }

    internal fun ProxyNode.withUriTlsOptions(params: Map<String, String>): ProxyNode {
        return copy(
            alpn = uriStringParam(params, "alpn") ?: alpn,
            fingerprint = normalizeTlsFingerprint(
                uriStringParam(
                    params,
                    "fp",
                    "fingerprint",
                    "client-fingerprint",
                    "client_fingerprint"
                )
            ) ?: fingerprint,
            allowInsecure = allowInsecure || insecureOptionKeys.any { key ->
                uriBooleanParam(params, key) == true
            },
            tlsDisableSni = uriBooleanParam(params, "disable_sni", "disable-sni") ?: tlsDisableSni,
            tlsMinVersion = uriStringParam(params, "tls_min_version", "tls-min-version", "min_version", "min-version")
                ?: tlsMinVersion,
            tlsMaxVersion = uriStringParam(params, "tls_max_version", "tls-max-version", "max_version", "max-version")
                ?: tlsMaxVersion,
            tlsCipherSuites = uriStringParam(params, "cipher_suites", "cipher-suites") ?: tlsCipherSuites,
            tlsCurvePreferences = uriStringParam(params, "curve_preferences", "curve-preferences")
                ?: tlsCurvePreferences,
            tlsCertificateSha256 = uriStringParam(
                params,
                "certificate_sha256",
                "certificate-sha256",
                "pinSHA256"
            ) ?: tlsCertificateSha256,
            tlsCertificatePublicKeySha256 = uriStringParam(
                params,
                "certificate_public_key_sha256",
                "certificate-public-key-sha256"
            ) ?: tlsCertificatePublicKeySha256,
            tlsCertificate = uriStringParam(params, "cert", "certificate") ?: tlsCertificate,
            tlsCertificatePath = uriStringParam(
                params,
                "certificate-path",
                "certificate_path",
                "cert-path",
                "cert_path"
            ) ?: tlsCertificatePath,
            tlsClientCertificate = uriStringParam(params, "client_certificate", "client-certificate")
                ?: tlsClientCertificate,
            tlsClientCertificatePath = uriStringParam(
                params,
                "client_certificate_path",
                "client-certificate-path"
            ) ?: tlsClientCertificatePath,
            tlsClientKey = uriStringParam(params, "client_key", "client-key") ?: tlsClientKey,
            tlsClientKeyPath = uriStringParam(params, "client_key_path", "client-key-path")
                ?: tlsClientKeyPath,
            tlsFragment = uriBooleanParam(params, "fragment", "tls_fragment", "tls-fragment") ?: tlsFragment,
            tlsFragmentFallbackDelay = uriStringParam(
                params,
                "fragment_fallback_delay",
                "fragment-fallback-delay"
            ) ?: tlsFragmentFallbackDelay,
            tlsRecordFragment = uriBooleanParam(params, "record_fragment", "record-fragment") ?: tlsRecordFragment,
            tlsKernelTx = uriBooleanParam(params, "kernel_tx", "kernel-tx") ?: tlsKernelTx,
            tlsKernelRx = uriBooleanParam(params, "kernel_rx", "kernel-rx") ?: tlsKernelRx,
            echEnabled = uriBooleanParam(params, "ech", "ech-enabled", "ech_enabled")
                ?: echEnabled,
            echConfig = uriStringParam(params, "ech-config", "ech_config") ?: echConfig,
            echConfigPath = uriStringParam(params, "ech-config-path", "ech_config_path")
                ?: echConfigPath,
            echQueryServerName = uriStringParam(
                params,
                "ech-query-server-name",
                "ech_query_server_name"
            ) ?: echQueryServerName
        )
    }

    internal fun parseUriParams(query: String?): Map<String, String> {
        if (query.isNullOrBlank()) return emptyMap()
        return query.split("&")
            .mapNotNull { entry ->
                val parts = entry.split("=", limit = 2)
                if (parts.isEmpty()) return@mapNotNull null
                val key = decodeName(parts[0])
                val value = decodeName(parts.getOrElse(1) { "" })
                key to value
            }
            .toMap()
    }

    internal fun uriStringParam(params: Map<String, String>, vararg keys: String): String? {
        return firstNonBlank(*keys.map { params[it] }.toTypedArray())
    }

    internal fun uriBooleanParam(params: Map<String, String>, vararg keys: String): Boolean? {
        return parseBooleanOrNull(*keys.map { params[it] }.toTypedArray())
    }

    internal fun resolveNaiveProtocol(
        schemeOrType: String?,
        protocol: String?,
        proto: String?,
        quic: Boolean?
    ): String? {
        val normalizedSource = schemeOrType?.trim()?.lowercase(Locale.ROOT)
        val configuredProtocol = firstNonBlank(protocol, proto)?.lowercase(Locale.ROOT)
        return when {
            normalizedSource == "naive+quic" || quic == true || configuredProtocol == "quic" -> "quic"
            normalizedSource == "naive+https" || normalizedSource == "naive" -> "https"
            normalizedSource?.contains("naive") == true -> "https"
            configuredProtocol == "https" -> "https"
            else -> null
        }
    }

    internal fun normalizeTransportType(value: String?): String? {
        val normalized = value?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        return when (normalized) {
            "websocket" -> "ws"
            "http-upgrade" -> "httpupgrade"
            else -> normalized
        }
    }

    internal fun normalizeEnabledNetwork(value: String?): String? {
        val normalized = value?.trim()?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        return normalized.takeIf { it in supportedProxyNetworks }
    }

    internal fun resolveTransportType(
        rawNetwork: String?,
        headerType: String? = null
    ): String? {
        val normalizedNetwork = normalizeTransportType(rawNetwork) ?: return null
        val normalizedHeaderType = headerType?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
        val resolved = if (normalizedNetwork == "tcp" && normalizedHeaderType == "http") {
            "http"
        } else {
            normalizedNetwork
        }
        if (resolved == "tcp") return null
        return resolved.takeIf { it in supportedProxyTransports }
    }

    internal fun parseServerPort(raw: String): Pair<String, Int>? {
        val value = raw.trim()
        if (value.isBlank()) return null

        if (value.startsWith("[")) {
            val closingBracket = value.indexOf(']')
            if (closingBracket <= 1 || closingBracket >= value.lastIndex) return null
            val host = value.substring(1, closingBracket)
            val port = value.substring(closingBracket + 1).removePrefix(":").toIntOrNull() ?: return null
            return host to port
        }

        val separatorIndex = value.lastIndexOf(':')
        if (separatorIndex <= 0 || separatorIndex >= value.lastIndex) return null
        val host = value.substring(0, separatorIndex)
        val port = value.substring(separatorIndex + 1).toIntOrNull() ?: return null
        return host to port
    }

    internal data class TlsUriEndpoint(val server: String, val port: Int, val serverPorts: String? = null)

    // Hy2 and AnyTLS both specify 443 when the authority omits a port.
    internal fun parseTlsUriEndpoint(endpoint: String, allowPortHopping: Boolean): TlsUriEndpoint? {
        val server: String
        val ports: String?
        if (endpoint.startsWith('[')) {
            val closingBracket = endpoint.indexOf(']')
            if (closingBracket <= 1) return null
            server = endpoint.substring(1, closingBracket)
            val suffix = endpoint.substring(closingBracket + 1)
            if (suffix.isNotEmpty() && !suffix.startsWith(':')) return null
            ports = suffix.takeIf { it.isNotEmpty() }?.substring(1)
        } else {
            if (endpoint.count { it == ':' } > 1) return null
            server = endpoint.substringBefore(':')
            ports = if (endpoint.contains(':')) endpoint.substringAfter(':') else null
        }
        if (server.isBlank() || server.any { it.isWhitespace() || it in "[]/@" }) return null
        if (ports == null) return TlsUriEndpoint(server, 443)
        val port = ports.toIntOrNull()
        if (port != null) return port.takeIf { it in 1..65535 }?.let { TlsUriEndpoint(server, it) }
        if (!allowPortHopping) return null
        val entries = ports.split(',')
        for (entry in entries) {
            val bounds = entry.split('-')
            if (bounds.size !in 1..2 || bounds.any { !portPattern.matches(it) }) return null
            val start = bounds.first().toInt()
            val end = bounds.last().toInt()
            if (start !in 1..65535 || end !in start..65535) return null
        }
        return TlsUriEndpoint(server, entries.first().substringBefore('-').toInt(), ports)
    }

    internal fun firstNonBlank(vararg values: String?): String? {
        return values.firstOrNull { !it.isNullOrBlank() }?.trim()?.takeIf { it.isNotEmpty() }
    }

    internal fun firstPortFromPortList(serverPorts: String?): Int? {
        return serverPorts
            ?.split(",")
            ?.firstNotNullOfOrNull { entry ->
                portPattern.find(entry)
                    ?.value
                    ?.toIntOrNull()
                    ?.takeIf { it in 1..65535 }
            }
    }

    internal fun extractHostHeader(headers: JSONObject?): String? {
        return firstNonBlank(
            jsonCommaSeparatedString(headers?.opt("Host")),
            jsonCommaSeparatedString(headers?.opt("host"))
        )
    }

    internal fun jsonCommaSeparatedString(value: Any?): String? = when (value) {
        is JSONArray -> value.toCommaSeparatedString()
        else -> jsonScalarString(value)
    }

    internal fun jsonScalarString(value: Any?): String? {
        return when (value) {
            null, JSONObject.NULL -> null
            is JSONObject, is JSONArray -> null
            else -> value.toString().trim().takeIf { it.isNotEmpty() }
        }
    }

    internal fun jsonListOrScalarString(value: Any?): String? {
        return when (value) {
            is JSONArray -> buildList {
                for (index in 0 until value.length()) {
                    jsonScalarString(value.opt(index))?.let { add(it) }
                }
            }.takeIf { it.isNotEmpty() }?.joinToString("\n")
            else -> jsonScalarString(value)
        }
    }

    internal fun jsonObjectString(value: JSONObject?): String? {
        return value?.takeIf { it.length() > 0 }?.toString()
    }

    private fun escapeSip003(value: String): String = buildString(value.length) {
        for (ch in value) {
            if (ch == '\\' || ch == ';' || ch == '=') append('\\')
            append(ch)
        }
    }

    internal fun pluginOptionsValue(value: JSONObject?): String? {
        if (value == null || value.length() == 0) return null
        val parts = buildList {
            val keys = value.keys()
            while (keys.hasNext()) {
                val rawKey = keys.next().trim()
                if (rawKey.isEmpty()) continue
                val key = escapeSip003(rawKey)
                val rawValue = value.opt(rawKey)
                when (rawValue) {
                    null, JSONObject.NULL -> Unit
                    is Boolean -> if (rawValue) add(key)
                    else -> {
                        val optionValue = rawValue.toString().trim()
                        when {
                            optionValue.isEmpty() -> add(key)
                            key.equals("tls", ignoreCase = true) && optionValue.equals("false", ignoreCase = true) -> Unit
                            key.equals("tls", ignoreCase = true) && optionValue.equals("true", ignoreCase = true) -> add(key)
                            else -> add("$key=${escapeSip003(optionValue)}")
                        }
                    }
                }
            }
        }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(";")
    }

    internal fun parseBooleanOrNull(vararg values: String?): Boolean? {
        return values.firstNotNullOfOrNull { value ->
            when (value?.trim()?.lowercase()) {
                "1", "true", "yes", "on" -> true
                "0", "false", "no", "off" -> false
                else -> null
            }
        }
    }

    internal fun optBooleanField(obj: JSONObject?, vararg keys: String): Boolean? {
        val source = obj ?: return null
        for (key in keys) {
            if (source.has(key)) {
                return parseBooleanOrNull(jsonScalarString(source.opt(key)))
            }
        }
        return null
    }

    internal fun jsonInsecureEnabled(vararg sources: JSONObject?): Boolean {
        return sources.any { source ->
            insecureOptionKeys.any { key -> optBooleanField(source, key) == true }
        }
    }

    internal fun tryBase64Decode(value: String): String {
        val sanitized = value.trim().replace("\n", "").replace("\r", "")
        if (sanitized.isBlank()) return value

        val candidates = buildList {
            add(sanitized)
            add(sanitized.trimEnd('='))
            add(sanitized.replace('-', '+').replace('_', '/'))
            add(sanitized.trimEnd('=').replace('-', '+').replace('_', '/'))
        }.distinct()

        candidates.forEach { candidate ->
            if (candidate.isBlank()) return@forEach
            val padding = (4 - candidate.length % 4) % 4
            val adjusted = candidate + "=".repeat(padding)
            base64DecodeFlags.forEach { flag ->
                runCatching {
                    String(Base64.decode(adjusted, flag), StandardCharsets.UTF_8).trim()
                }.getOrNull()?.let { return it }
            }
        }

        return value
    }

    internal fun decodeName(value: String): String {
        return runCatching {
            Uri.decode(value)
        }.getOrDefault(value)
    }

    internal fun extractUserInfo(uri: Uri): String? {
        val authority = uri.encodedAuthority ?: return null
        if (!authority.contains('@')) return null
        return decodeName(authority.substringBefore('@'))
    }

    internal fun parseBooleanField(vararg values: String?): Boolean {
        return values.any { v ->
            v != null && (v == "1" || v.equals("true", true))
        }
    }

    internal fun parseIntField(vararg values: String?): Int? {
        return values.firstNotNullOfOrNull { it?.trim()?.toIntOrNull() }
    }

    internal fun parseShadowsocksPlugin(value: String?): Pair<String?, String?> {
        val normalized = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null to null
        val parts = normalized.split(';', limit = 2)
        val plugin = parts.firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val options = parts.getOrNull(1)?.trim()?.takeIf { it.isNotEmpty() }
        return plugin to options
    }

}
