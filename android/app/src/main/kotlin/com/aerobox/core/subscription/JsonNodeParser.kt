package com.aerobox.core.subscription

import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.normalizeTlsFingerprint
import org.json.JSONArray
import org.json.JSONObject

/**
 * JSON/SIP008-based proxy node parsers.
 *
 * Extracted from [SubscriptionParser] for maintainability.
 * Delegates to [UriNodeParser] for shared helpers.
 */
internal object JsonNodeParser {

    internal fun parseJsonContent(content: String): NodeParseBatch {
        return runCatching {
            if (content.trimStart().startsWith("[")) {
                parseJsonArray(JSONArray(content))
            } else {
                val jsonObject = JSONObject(content)
                when {
                    jsonObject.has("servers") -> parseJsonArray(jsonObject.getJSONArray("servers"))
                    jsonObject.has("outbounds") -> parseJsonArray(jsonObject.getJSONArray("outbounds"))
                    else -> parseJsonArray(JSONArray().put(jsonObject))
                }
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
            val obj = array.optJSONObject(index) ?: run {
                diagnostics = diagnostics.withIgnored("invalid_json_item")
                continue
            }
            val transport = obj.optJSONObject("transport")
            val multiplex = obj.optJSONObject("multiplex")
            val tlsObject = obj.optJSONObject("tls")
            val realityObject = tlsObject?.optJSONObject("reality")
            val utlsObject = tlsObject?.optJSONObject("utls")
            val echObject = tlsObject?.optJSONObject("ech") ?: obj.optJSONObject("ech")
            val obfsObject = obj.optJSONObject("obfs")
            val headersObject = obj.optJSONObject("headers")
            val udpOverTcp = parseUdpOverTcpValue(obj.opt("udp_over_tcp"))
            val typeRaw = obj.optString("type", obj.optString("protocol", "")).lowercase()
            val type = when {
                typeRaw == "ss" || typeRaw == "shadowsocks" -> {
                    val method = obj.optString("method")
                    if (method.startsWith("2022-")) ProxyType.SHADOWSOCKS_2022 else ProxyType.SHADOWSOCKS
                }
                typeRaw.contains("vmess") -> ProxyType.VMESS
                typeRaw.contains("vless") -> ProxyType.VLESS
                typeRaw.contains("trojan") -> ProxyType.TROJAN
                typeRaw == "anytls" -> ProxyType.ANYTLS
                typeRaw.contains("hysteria2") || typeRaw == "hy2" -> ProxyType.HYSTERIA2
                typeRaw.contains("tuic") -> ProxyType.TUIC
                typeRaw.contains("naive") -> ProxyType.NAIVE
                typeRaw == "socks" || typeRaw == "socks5" -> ProxyType.SOCKS
                typeRaw == "http" || typeRaw == "https" -> ProxyType.HTTP
                else -> {
                    diagnostics = diagnostics.withIgnored("unsupported_json_type")
                    continue
                }
            }
            if ((type == ProxyType.SHADOWSOCKS || type == ProxyType.SHADOWSOCKS_2022) &&
                obj.optString("plugin", "").equals("shadow-tls", ignoreCase = true)
            ) {
                diagnostics = diagnostics.withIgnored("unsupported_json_type")
                continue
            }
            val unsupportedOption = UnsupportedNodeOptions.find(type, obj)
            if (unsupportedOption != null) {
                diagnostics = diagnostics.withIgnored("unsupported_node_option:$unsupportedOption")
                continue
            }
            val importedOptions = try {
                ImportedNodeOptions.read(type, obj, ImportedNodeOptions.Format.JSON)
            } catch (error: ImportedNodeOptions.InvalidField) {
                diagnostics = diagnostics.withIgnored("invalid_node_option:${error.field}")
                continue
            }

            val server = obj.optString("server", obj.optString("address", ""))
            val serverPorts = UriNodeParser.firstNonBlank(
                obj.optJSONArray("server_ports")?.toCommaSeparatedString(),
                obj.optString("server_ports", "").ifBlank { null },
                obj.optJSONArray("server-ports")?.toCommaSeparatedString(),
                obj.optString("server-ports", "").ifBlank { null },
                obj.optJSONArray("ports")?.toCommaSeparatedString(),
                obj.optString("ports", "").ifBlank { null },
                obj.optString("mport", "").ifBlank { null }
            )
            val resolvedPort = obj.optInt("server_port", obj.optInt("port", -1)).takeIf { it > 0 }
                ?: (if (type == ProxyType.HYSTERIA2) UriNodeParser.firstPortFromPortList(serverPorts) else null)
                ?: (if (type == ProxyType.NAIVE) 443 else null)
            if (server.isBlank() || resolvedPort == null) {
                diagnostics = diagnostics.withIgnored("missing_json_endpoint")
                continue
            }
            val port: Int = resolvedPort
            val configuredNetwork = UriNodeParser.firstNonBlank(
                obj.optString("network", "").ifBlank { null },
                obj.optString("net", "").ifBlank { null }
            )
            val resolvedTransportType = UriNodeParser.resolveTransportType(
                rawNetwork = UriNodeParser.firstNonBlank(
                    transport?.optString("type", "")?.ifBlank { null },
                    configuredNetwork
                ),
                headerType = UriNodeParser.firstNonBlank(
                    obj.optString("headerType", "").ifBlank { null },
                    obj.optString("header_type", "").ifBlank { null }
                )
            )
            val naiveProtocol = if (type == ProxyType.NAIVE) {
                UriNodeParser.resolveNaiveProtocol(
                    typeRaw,
                    obj.optString("protocol", "").ifBlank { null },
                    obj.optString("proto", "").ifBlank { null },
                    UriNodeParser.parseBooleanOrNull(UriNodeParser.jsonScalarString(obj.opt("quic")))
                )
            } else {
                null
            }
            val transportType = if (type == ProxyType.NAIVE && naiveProtocol == "quic") {
                "quic"
            } else {
                resolvedTransportType
            }
            val enabledNetwork = UriNodeParser.normalizeEnabledNetwork(configuredNetwork)
            if (!configuredNetwork.isNullOrBlank() && transport == null && transportType == null && enabledNetwork == null) {
                diagnostics = diagnostics.withIgnored("unsupported_json_network")
                continue
            }
            if (transport != null &&
                !transport.optString("type", "").isNullOrBlank() &&
                transportType == null
            ) {
                diagnostics = diagnostics.withIgnored("unsupported_json_transport")
                continue
            }

            val anytlsMinIdleSession = UriNodeParser.jsonScalarString(obj.opt("min_idle_session"))?.toIntOrNull()
            if (type == ProxyType.ANYTLS && !obj.isNull("min_idle_session") &&
                (anytlsMinIdleSession == null || anytlsMinIdleSession < 0)
            ) {
                diagnostics = diagnostics.withIgnored("invalid_json_min_idle_session")
                continue
            }
            if (type == ProxyType.ANYTLS) {
                val invalidDuration = listOf("idle_session_check_interval", "idle_session_timeout")
                    .firstOrNull { key ->
                        !obj.isNull(key) && (obj.opt(key) !is String || obj.getString(key).isBlank())
                    }
                if (invalidDuration != null) {
                    diagnostics = diagnostics.withIgnored("invalid_json_$invalidDuration")
                    continue
                }
            }
            val upMbps = UriNodeParser.jsonScalarString(obj.opt("up_mbps"))?.toIntOrNull()?.takeIf { it >= 0 }
            val downMbps = UriNodeParser.jsonScalarString(obj.opt("down_mbps"))?.toIntOrNull()?.takeIf { it >= 0 }
            if (type == ProxyType.HYSTERIA2) {
                if (!obj.isNull("up_mbps") && upMbps == null) {
                    diagnostics = diagnostics.withIgnored("unrepresentable_json_up_bandwidth")
                    continue
                }
                if (!obj.isNull("down_mbps") && downMbps == null) {
                    diagnostics = diagnostics.withIgnored("unrepresentable_json_down_bandwidth")
                    continue
                }
            }
            val muxValues = mapOf(
                "max_connections" to multiplex?.opt("max_connections"),
                "min_streams" to multiplex?.opt("min_streams"),
                "max_streams" to multiplex?.opt("max_streams"),
                "brutal.up_mbps" to multiplex?.optJSONObject("brutal")?.opt("up_mbps"),
                "brutal.down_mbps" to multiplex?.optJSONObject("brutal")?.opt("down_mbps")
            ).mapValues { (_, value) -> value?.takeUnless { it == JSONObject.NULL } }
            val invalidMuxNumber = muxValues.entries.firstOrNull { (_, value) ->
                value != null && value.toString().trim().toIntOrNull() == null
            }
            if (invalidMuxNumber != null) {
                diagnostics = diagnostics.withIgnored("invalid_multiplex_number:${invalidMuxNumber.key}")
                continue
            }
            val muxNumbers = muxValues.mapValues { (_, value) -> value?.toString()?.trim()?.toIntOrNull() }

            result += importedOptions.applyTo(ProxyNode(
                name = listOf("name", "ps", "tag")
                    .map { obj.optString(it, "") }
                    .firstOrNull { it.isNotBlank() } ?: type.name,
                type = type,
                server = server,
                port = port,
                bindInterface = UriNodeParser.jsonScalarString(obj.opt("bind_interface")),
                connectTimeout = UriNodeParser.jsonScalarString(obj.opt("connect_timeout")),
                tcpFastOpen = UriNodeParser.optBooleanField(obj, "tcp_fast_open", "tcpFastOpen"),
                tcpMultiPath = UriNodeParser.optBooleanField(obj, "tcp_multi_path", "tcpMultiPath"),
                udpFragment = UriNodeParser.optBooleanField(obj, "udp_fragment", "udpFragment"),
                networkStrategy = UriNodeParser.jsonScalarString(obj.opt("network_strategy")),
                networkType = UriNodeParser.jsonListOrScalarString(obj.opt("network_type")),
                fallbackNetworkType = UriNodeParser.jsonListOrScalarString(obj.opt("fallback_network_type")),
                fallbackDelay = UriNodeParser.jsonScalarString(obj.opt("fallback_delay")),
                disableTcpKeepAlive = UriNodeParser.optBooleanField(
                    obj,
                    "disable_tcp_keep_alive",
                    "disableTcpKeepAlive"
                ),
                tcpKeepAlive = UriNodeParser.jsonScalarString(obj.opt("tcp_keep_alive")),
                tcpKeepAliveInterval = UriNodeParser.jsonScalarString(
                    obj.opt("tcp_keep_alive_interval")
                ),
                uuid = obj.optString("uuid", obj.optString("id", "")).ifBlank { null },
                alterId = UriNodeParser.parseIntField(
                    obj.optString("alter_id", "").ifBlank { null },
                    obj.optString("alterId", "").ifBlank { null },
                    obj.optString("aid", "").ifBlank { null }
                ) ?: 0,
                globalPadding = UriNodeParser.optBooleanField(obj, "global_padding", "globalPadding"),
                authenticatedLength = UriNodeParser.optBooleanField(
                    obj,
                    "authenticated_length",
                    "authenticatedLength"
                ),
                password = obj.optString("password", "").ifBlank { null },
                method = obj.optString("method", "").ifBlank { null },
                flow = obj.optString("flow", "").ifBlank { null },
                security = if (type == ProxyType.NAIVE) null else obj.optString("security", "").ifBlank { null },
                network = enabledNetwork,
                transportType = transportType,
                tls = type == ProxyType.NAIVE
                        || type == ProxyType.ANYTLS
                        || typeRaw == "https"
                        || obj.optBoolean("tls", false)
                        || tlsObject?.optBoolean("enabled", false) == true
                        || realityObject?.optBoolean("enabled", false) == true,
                sni = UriNodeParser.firstNonBlank(
                    obj.optString("sni", "").ifBlank { null },
                    tlsObject?.optString("server_name", "")?.ifBlank { null },
                    tlsObject?.optString("sni", "")?.ifBlank { null }
                ),
                transportHost = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonCommaSeparatedString(obj.opt("host")),
                    UriNodeParser.jsonCommaSeparatedString(transport?.opt("host")),
                    UriNodeParser.extractHostHeader(headersObject),
                    UriNodeParser.extractHostHeader(transport?.optJSONObject("headers"))
                ),
                transportPath = UriNodeParser.firstNonBlank(
                    obj.optString("path", "").ifBlank { null },
                    transport?.optString("path", "")?.ifBlank { null }
                ),
                transportMethod = transport?.optString("method", "")?.ifBlank { null },
                transportHeaders = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonObjectString(transport?.optJSONObject("headers")),
                    UriNodeParser.jsonScalarString(transport?.opt("headers")),
                    UriNodeParser.jsonObjectString(headersObject),
                    UriNodeParser.jsonScalarString(obj.opt("headers"))
                ),
                transportIdleTimeout = UriNodeParser.firstNonBlank(
                    transport?.optString("idle_timeout", "")?.ifBlank { null },
                    transport?.optString("idle-timeout", "")?.ifBlank { null }
                ),
                transportPingTimeout = UriNodeParser.firstNonBlank(
                    transport?.optString("ping_timeout", "")?.ifBlank { null },
                    transport?.optString("ping-timeout", "")?.ifBlank { null }
                ),
                grpcPermitWithoutStream = UriNodeParser.optBooleanField(
                    transport,
                    "permit_without_stream",
                    "permit-without-stream"
                ),
                transportServiceName = UriNodeParser.firstNonBlank(
                    obj.optString("service_name", obj.optString("serviceName", "")).ifBlank { null },
                    transport?.optString("service_name", "")?.ifBlank { null },
                    transport?.optString("serviceName", "")?.ifBlank { null },
                    if (transportType == "grpc") {
                        UriNodeParser.firstNonBlank(
                            obj.optString("path", "").ifBlank { null },
                            transport?.optString("path", "")?.ifBlank { null }
                        )
                    } else {
                        null
                    }
                ),
                wsMaxEarlyData = transport?.optInt("max_early_data", -1)?.takeIf { it >= 0 },
                wsEarlyDataHeaderName = transport?.optString("early_data_header_name", "")?.ifBlank { null },
                alpn = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonCommaSeparatedString(obj.opt("alpn")),
                    UriNodeParser.jsonCommaSeparatedString(tlsObject?.opt("alpn"))
                ),
                tlsDisableSni = UriNodeParser.optBooleanField(tlsObject, "disable_sni", "disable-sni")
                    ?: UriNodeParser.optBooleanField(obj, "disable_sni", "disable-sni"),
                tlsMinVersion = UriNodeParser.firstNonBlank(
                    tlsObject?.optString("min_version", "")?.ifBlank { null },
                    tlsObject?.optString("min-version", "")?.ifBlank { null },
                    obj.optString("tls_min_version", "").ifBlank { null }
                ),
                tlsMaxVersion = UriNodeParser.firstNonBlank(
                    tlsObject?.optString("max_version", "")?.ifBlank { null },
                    tlsObject?.optString("max-version", "")?.ifBlank { null },
                    obj.optString("tls_max_version", "").ifBlank { null }
                ),
                tlsCipherSuites = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("cipher_suites")),
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("cipher-suites")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("tls_cipher_suites"))
                ),
                tlsCurvePreferences = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("curve_preferences")),
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("curve-preferences")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("tls_curve_preferences"))
                ),
                fingerprint =
                    if (utlsObject != null && !utlsObject.optBoolean("enabled", true)) {
                        ""
                    } else {
                        normalizeTlsFingerprint(UriNodeParser.firstNonBlank(
                            obj.optString("fingerprint", obj.optString("fp", "")).ifBlank { null },
                            utlsObject?.optString("fingerprint", "")?.ifBlank { null }
                        ) ?: utlsObject?.let { "" })
                    },
                publicKey = if (type == ProxyType.NAIVE || realityObject?.optBoolean("enabled", false) == false) {
                    null
                } else {
                    UriNodeParser.firstNonBlank(
                        obj.optString("public_key", obj.optString("pbk", "")).ifBlank { null },
                        realityObject?.optString("public_key", "")?.ifBlank { null }
                    )
                },
                shortId = if (type == ProxyType.NAIVE || realityObject?.optBoolean("enabled", false) == false) {
                    null
                } else {
                    UriNodeParser.firstNonBlank(
                        obj.optString("short_id", obj.optString("sid", "")).ifBlank { null },
                        realityObject?.optString("short_id", "")?.ifBlank { null }
                    )
                },
                packetEncoding = if (type == ProxyType.VMESS || type == ProxyType.VLESS) {
                    UriNodeParser.firstNonBlank(
                        obj.optString("packet_encoding", obj.optString("packetEncoding", "")).ifBlank { null },
                        obj.optString("packet-encoding", "").ifBlank { null }
                    )
                } else {
                    null
                },
                username = obj.optString("username", "").ifBlank { null },
                socksVersion = if (type == ProxyType.SOCKS) UriNodeParser.firstNonBlank(
                    obj.optString("version", "").ifBlank { null },
                    when (typeRaw) {
                        "socks5" -> "5"
                        else -> null
                    }
                ) else null,
                allowInsecure = UriNodeParser.jsonInsecureEnabled(obj, tlsObject),
                plugin = obj.optString("plugin", "").ifBlank { null },
                pluginOpts = UriNodeParser.firstNonBlank(
                    UriNodeParser.pluginOptionsValue(obj.optJSONObject("plugin_opts")),
                    UriNodeParser.pluginOptionsValue(obj.optJSONObject("plugin-opts")),
                    UriNodeParser.jsonScalarString(obj.opt("plugin_opts")),
                    UriNodeParser.jsonScalarString(obj.opt("plugin-opts"))
                ),
                udpOverTcpEnabled = udpOverTcp.first,
                udpOverTcpVersion = udpOverTcp.second,
                obfsType = UriNodeParser.firstNonBlank(
                    obfsObject?.optString("type", "")?.ifBlank { null },
                    (obj.opt("obfs") as? String)?.ifBlank { null }
                ),
                obfsPassword = UriNodeParser.firstNonBlank(
                    obfsObject?.optString("password", "")?.ifBlank { null },
                    obj.optString("obfs_password", "").ifBlank { null },
                    obj.optString("obfs-password", "").ifBlank { null }
                ),
                serverPorts = serverPorts,
                hopInterval = UriNodeParser.firstNonBlank(
                    obj.optString("hop_interval", "").ifBlank { null },
                    obj.optString("hop-interval", "").ifBlank { null }
                ),
                upMbps = upMbps,
                downMbps = downMbps,
                brutalDebug = UriNodeParser.optBooleanField(obj, "brutal_debug", "brutal-debug"),
                muxEnabled = UriNodeParser.optBooleanField(multiplex, "enabled"),
                muxProtocol = multiplex?.optString("protocol", "")?.ifBlank { null },
                muxMaxConnections = muxNumbers["max_connections"],
                muxMinStreams = muxNumbers["min_streams"],
                muxMaxStreams = muxNumbers["max_streams"],
                muxPadding = UriNodeParser.optBooleanField(multiplex, "padding"),
                muxBrutalEnabled = UriNodeParser.optBooleanField(
                    multiplex?.optJSONObject("brutal"),
                    "enabled"
                ),
                muxBrutalUpMbps = muxNumbers["brutal.up_mbps"],
                muxBrutalDownMbps = muxNumbers["brutal.down_mbps"],
                congestionControl = UriNodeParser.firstNonBlank(
                    obj.optString("congestion_control", "").ifBlank { null },
                    obj.optString("congestion-control", "").ifBlank { null },
                    obj.optString("quic_congestion_control", "").ifBlank { null },
                    obj.optString("quic-congestion-control", "").ifBlank { null }
                ),
                udpRelayMode = UriNodeParser.firstNonBlank(
                    obj.optString("udp_relay_mode", "").ifBlank { null },
                    obj.optString("udp-relay-mode", "").ifBlank { null }
                ),
                udpOverStream = UriNodeParser.optBooleanField(obj, "udp_over_stream", "udp-over-stream"),
                zeroRttHandshake = UriNodeParser.optBooleanField(
                    obj,
                    "zero_rtt_handshake",
                    "zero-rtt-handshake"
                ),
                heartbeat = UriNodeParser.firstNonBlank(
                    obj.optString("heartbeat", "").ifBlank { null },
                    obj.optString("tuic_heartbeat", "").ifBlank { null }
                ),
                anytlsIdleSessionCheckInterval = UriNodeParser.jsonScalarString(obj.opt("idle_session_check_interval")),
                anytlsIdleSessionTimeout = UriNodeParser.jsonScalarString(obj.opt("idle_session_timeout")),
                anytlsMinIdleSession = anytlsMinIdleSession,
                naiveProtocol = naiveProtocol,
                naiveExtraHeaders = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonObjectString(obj.optJSONObject("extra_headers")),
                    UriNodeParser.jsonObjectString(obj.optJSONObject("extra-headers")),
                    UriNodeParser.jsonScalarString(obj.opt("extra_headers")),
                    UriNodeParser.jsonScalarString(obj.opt("extra-headers"))
                ),
                naiveInsecureConcurrency = obj.optInt("insecure_concurrency", -1).takeIf { it > 0 }
                    ?: obj.optInt("insecure-concurrency", -1).takeIf { it > 0 },
                naiveStreamReceiveWindow = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(obj.opt("stream_receive_window")),
                    UriNodeParser.jsonScalarString(obj.opt("stream-receive-window"))
                ),
                naiveQuicSessionReceiveWindow = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(obj.opt("quic_session_receive_window")),
                    UriNodeParser.jsonScalarString(obj.opt("quic-session-receive-window"))
                ),
                tlsCertificate = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("certificate")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("certificate")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("cert"))
                ),
                tlsCertificatePath = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(tlsObject?.opt("certificate_path")),
                    UriNodeParser.jsonScalarString(tlsObject?.opt("certificate-path")),
                    UriNodeParser.jsonScalarString(obj.opt("certificate_path")),
                    UriNodeParser.jsonScalarString(obj.opt("certificate-path"))
                ),
                tlsCertificatePublicKeySha256 = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("certificate_public_key_sha256")),
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("certificate-public-key-sha256")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("certificate_public_key_sha256"))
                ),
                tlsCertificateSha256 = UriNodeParser.jsonCommaSeparatedString(tlsObject?.opt("certificate_sha256")),
                tlsClientCertificate = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("client_certificate")),
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("client-certificate"))
                ),
                tlsClientCertificatePath = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(tlsObject?.opt("client_certificate_path")),
                    UriNodeParser.jsonScalarString(tlsObject?.opt("client-certificate-path"))
                ),
                tlsClientKey = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("client_key")),
                    UriNodeParser.jsonListOrScalarString(tlsObject?.opt("client-key"))
                ),
                tlsClientKeyPath = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(tlsObject?.opt("client_key_path")),
                    UriNodeParser.jsonScalarString(tlsObject?.opt("client-key-path"))
                ),
                tlsFragment = UriNodeParser.optBooleanField(tlsObject, "fragment"),
                tlsFragmentFallbackDelay = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(tlsObject?.opt("fragment_fallback_delay")),
                    UriNodeParser.jsonScalarString(tlsObject?.opt("fragment-fallback-delay"))
                ),
                tlsRecordFragment = UriNodeParser.optBooleanField(tlsObject, "record_fragment", "record-fragment"),
                tlsKernelTx = UriNodeParser.optBooleanField(tlsObject, "kernel_tx", "kernel-tx"),
                tlsKernelRx = UriNodeParser.optBooleanField(tlsObject, "kernel_rx", "kernel-rx"),
                echEnabled = UriNodeParser.optBooleanField(echObject, "enabled")
                    ?: UriNodeParser.parseBooleanOrNull(UriNodeParser.jsonScalarString(obj.opt("ech")))
                    ?: UriNodeParser.optBooleanField(obj, "ech_enabled", "ech-enabled"),
                echConfig = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonListOrScalarString(echObject?.opt("config")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("ech_config")),
                    UriNodeParser.jsonListOrScalarString(obj.opt("ech-config"))
                ),
                echConfigPath = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(echObject?.opt("config_path")),
                    UriNodeParser.jsonScalarString(echObject?.opt("config-path")),
                    UriNodeParser.jsonScalarString(obj.opt("ech_config_path")),
                    UriNodeParser.jsonScalarString(obj.opt("ech-config-path"))
                ),
                echQueryServerName = UriNodeParser.firstNonBlank(
                    UriNodeParser.jsonScalarString(echObject?.opt("query_server_name")),
                    UriNodeParser.jsonScalarString(echObject?.opt("query-server-name")),
                    UriNodeParser.jsonScalarString(obj.opt("ech_query_server_name")),
                    UriNodeParser.jsonScalarString(obj.opt("ech-query-server-name"))
                )
            ))
        }
        return NodeParseBatch(nodes = result, diagnostics = diagnostics)
    }

}
