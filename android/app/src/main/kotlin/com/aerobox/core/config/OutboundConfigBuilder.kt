package com.aerobox.core.config

import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.effectiveEnabledNetwork
import com.aerobox.data.model.effectiveTransportType
import com.aerobox.data.model.effectiveTlsFingerprint
import com.aerobox.data.model.hasTlsOptions
import com.aerobox.data.model.usesQuicTransport
import com.aerobox.data.model.usesUdpOnlyTransport
import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the proxy outbound JSON consumed by the Rust configuration layer.
 *
 * Extracted from [ConfigGenerator] for readability — all methods are
 * package-private and called exclusively by the generator.
 */
internal object OutboundConfigBuilder {
    private val hysteriaPortRangePattern = Regex("""^(\d{1,5})\s*-\s*(\d{1,5})$""")

    fun buildProxyOutbound(
        node: ProxyNode
    ): JSONObject {
        validateTlsServerNameRequirements(node)
        val cleanServer = ConfigGenerator.normalizeOutboundServer(node.server)
        if (cleanServer.isBlank()) {
            throw LocalizedException.of(R.string.error_node_server_empty)
        }
        val enabledNetwork = node.effectiveEnabledNetwork()
        val transportType = node.effectiveTransportType()
        val outbound = JSONObject()
            .put("server", cleanServer)
            .put("server_port", node.port)

        when (node.type) {
            ProxyType.SHADOWSOCKS,
            ProxyType.SHADOWSOCKS_2022 -> {
                outbound.put("type", "shadowsocks")
                outbound.put("method", node.method ?: "aes-128-gcm")
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                node.plugin?.takeIf { it.isNotBlank() }?.let { outbound.put("plugin", it) }
                node.pluginOpts?.takeIf { it.isNotBlank() }?.let { outbound.put("plugin_opts", it) }
                buildUdpOverTcp(node.udpOverTcpEnabled, node.udpOverTcpVersion)?.let {
                    outbound.put("udp_over_tcp", it)
                }
            }

            ProxyType.VMESS -> {
                outbound.put("type", "vmess")
                node.uuid?.takeIf { it.isNotBlank() }?.let { outbound.put("uuid", it) }
                outbound.put("security", node.security ?: "auto")
                node.globalPadding?.let { outbound.put("global_padding", it) }
                node.authenticatedLength?.let { outbound.put("authenticated_length", it) }
                node.packetEncoding?.takeIf { it.isNotBlank() }?.let { outbound.put("packet_encoding", it) }
                if (node.tls) {
                    outbound.put("tls", buildTlsObject(node))
                }
            }

            ProxyType.VLESS -> {
                outbound.put("type", "vless")
                node.uuid?.takeIf { it.isNotBlank() }?.let { outbound.put("uuid", it) }
                node.flow?.takeIf { it.isNotBlank() }?.let { outbound.put("flow", it) }
                node.vlessEncryption?.let { outbound.put("encryption", it) }
                node.packetEncoding?.takeIf { it.isNotBlank() }?.let { outbound.put("packet_encoding", it) }
                if (node.tls || !node.publicKey.isNullOrBlank()) {
                    outbound.put("tls", buildTlsObject(node, includeReality = true))
                }
            }

            ProxyType.TROJAN -> {
                outbound.put("type", "trojan")
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                outbound.put("tls", buildTlsObject(node, includeReality = true))
            }

            ProxyType.ANYTLS -> {
                outbound.put("type", "anytls")
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                node.anytlsIdleSessionCheckInterval?.takeIf { it.isNotBlank() }?.let {
                    outbound.put("idle_session_check_interval", it)
                }
                node.anytlsIdleSessionTimeout?.takeIf { it.isNotBlank() }?.let {
                    outbound.put("idle_session_timeout", it)
                }
                node.anytlsMinIdleSession?.let { outbound.put("min_idle_session", it) }
                node.anytlsClientMetadata?.let { outbound.put("client_metadata", it) }
                node.anytlsDisableReuse?.let { outbound.put("disable_reuse", it) }
                outbound.put("tls", buildTlsObject(node))
            }

            ProxyType.HYSTERIA2 -> {
                outbound.put("type", "hysteria2")
                node.congestionControl?.takeIf(String::isNotBlank)?.let { outbound.put("congestion_control", it) }
                node.hysteria2DisableLossCompensation?.let { outbound.put("disable_loss_compensation", it) }
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                outbound.put("tls", buildTlsObject(node))
                if (!node.obfsType.isNullOrBlank() || node.obfsMinPacketSize != null || node.obfsMaxPacketSize != null) {
                    val obfs = JSONObject()
                        .put("type", node.obfsType)
                    node.obfsPassword?.takeIf { it.isNotEmpty() }?.let { obfs.put("password", it) }
                    node.obfsMinPacketSize?.let { obfs.put("min_packet_size", it) }
                    node.obfsMaxPacketSize?.let { obfs.put("max_packet_size", it) }
                    outbound.put("obfs", obfs)
                }
                normalizedHysteriaServerPorts(node.serverPorts)
                    .takeIf { it.isNotEmpty() }
                    ?.let { ports ->
                        outbound.remove("server_port")
                        val portArray = JSONArray()
                        ports.forEach { portArray.put(it) }
                        outbound.put("server_ports", portArray)
                    }
                node.hopInterval?.takeIf(String::isNotBlank)?.let(::normalizeHysteriaHopInterval)
                    ?.let { outbound.put("hop_interval", it) }
                node.hopIntervalMax?.takeIf(String::isNotBlank)?.let(::normalizeHysteriaHopInterval)
                    ?.let { outbound.put("hop_interval_max", it) }
                node.upMbps?.takeIf { it > 0 }?.let { outbound.put("up_mbps", it) }
                node.downMbps?.takeIf { it > 0 }?.let { outbound.put("down_mbps", it) }
            }

            ProxyType.TUIC -> {
                outbound.put("type", "tuic")
                node.uuid?.takeIf { it.isNotBlank() }?.let { outbound.put("uuid", it) }
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                node.congestionControl?.takeIf { it.isNotBlank() }?.let { outbound.put("congestion_control", it) }
                node.udpRelayMode?.takeIf { it.isNotBlank() }?.let { outbound.put("udp_relay_mode", it) }
                node.udpOverStream?.let { outbound.put("udp_over_stream", it) }
                node.zeroRttHandshake?.let { outbound.put("zero_rtt_handshake", it) }
                node.heartbeat?.takeIf { it.isNotBlank() }?.let { outbound.put("heartbeat", it) }
                outbound.put("tls", buildTlsObject(node))
            }

            ProxyType.TSUBASA -> {
                outbound.put("type", "tsubasa")
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                node.tsubasaObfs?.let { outbound.put("obfs", it) }
                node.tsubasaObfsMode?.takeIf { it.isNotBlank() }?.let { outbound.put("obfs_mode", it) }
                node.tsubasaLook?.takeIf { it.isNotBlank() }?.let { outbound.put("look", it) }
                node.sni?.takeIf { it.isNotBlank() }?.let { outbound.put("sni", it) }
                node.tsubasaFec?.let { outbound.put("fec", it) }
                node.tsubasaPaths?.let { outbound.put("paths", it) }
                node.tsubasaPq?.let { outbound.put("pq", it) }
                node.tsubasaHop?.takeIf { it.isNotBlank() }?.let { outbound.put("hop", it) }
            }

            ProxyType.NAIVE -> {
                outbound.put("type", "naive")
                node.username?.takeIf { it.isNotBlank() }?.let { outbound.put("username", it) }
                node.password?.takeIf { it.isNotBlank() }?.let { outbound.put("password", it) }
                outbound.put("tls", buildNaiveTlsObject(node))
                if (node.naiveProtocol.equals("quic", ignoreCase = true) || node.transportType.equals("quic", ignoreCase = true)) {
                    outbound.put("quic", true)
                    node.congestionControl?.takeIf { it.isNotBlank() }?.let {
                        outbound.put("quic_congestion_control", it)
                    }
                    node.naiveQuicSessionReceiveWindow?.takeIf { it.isNotBlank() }?.let {
                        outbound.put("quic_session_receive_window", it)
                    }
                }
                node.naiveInsecureConcurrency?.let {
                    outbound.put("insecure_concurrency", it)
                }
                node.naiveStreamReceiveWindow?.takeIf { it.isNotBlank() }?.let {
                    outbound.put("stream_receive_window", it)
                }
                buildHeaderObject(node.naiveExtraHeaders)?.let { outbound.put("extra_headers", it) }
                buildUdpOverTcp(node.udpOverTcpEnabled, node.udpOverTcpVersion)?.let {
                    outbound.put("udp_over_tcp", it)
                }
            }

            ProxyType.SOCKS -> {
                outbound.put("type", "socks")
                node.username?.let { outbound.put("username", it) }
                node.password?.let { outbound.put("password", it) }
                buildUdpOverTcp(node.udpOverTcpEnabled, node.udpOverTcpVersion)?.let {
                    outbound.put("udp_over_tcp", it)
                }
            }

            ProxyType.HTTP -> {
                outbound.put("type", "http")
                node.httpVersion?.let { outbound.put("version", it) }
                node.httpDisableVersionFallback?.let { outbound.put("disable_version_fallback", it) }
                node.httpIdleTimeout?.takeIf(String::isNotBlank)?.let { outbound.put("idle_timeout", it) }
                node.httpPingTimeout?.takeIf(String::isNotBlank)?.let { outbound.put("ping_timeout", it) }
                node.username?.let { outbound.put("username", it) }
                node.password?.let { outbound.put("password", it) }
                if (node.tls) {
                    outbound.put("tls", buildTlsObject(node))
                }
                normalizedTransportPath(node.transportPath)?.let { outbound.put("path", it) }
                buildHeaderObject(node.transportHeaders, node.transportHost)?.let { headers ->
                    outbound.put("headers", headers)
                }
            }
        }

        if ((node.tlsKernelTx == true || node.tlsKernelRx == true) && !outbound.has("tls")) {
            throw LocalizedException.of(R.string.node_edit_kernel_tls_conflict)
        }
        enabledNetwork?.let { outbound.put("network", it) }
        applyDialFields(outbound, node)
        transportType?.takeIf {
            node.type == ProxyType.VMESS ||
                node.type == ProxyType.VLESS ||
                node.type == ProxyType.TROJAN
        }?.let {
            outbound.put("transport", buildTransport(node, it))
        }
        if (supportsMultiplex(node)) {
            applyMultiplex(outbound, node)
        }
        if (!outbound.has("domain_resolver") &&
            (node.type == ProxyType.NAIVE || !ConfigGenerator.isIpLiteral(cleanServer))) {
            // Naive's Cronet dialer requires a resolver even for an IP server.
            // Resolve only the proxy server address locally. Applying a global
            // address strategy here would also resolve destination domains and
            // break DNS64/NAT64 setups on IPv6-only servers.
            outbound.put(
                "domain_resolver",
                JSONObject()
                    .put("server", ConfigGenerator.DNS_DIRECT_TAG)
                    // Resolves the proxy entrance, independently of website IPv6 support.
                    .put("strategy", "prefer_ipv4")
            )
        }
        return outbound
    }

    // ── Private helpers ──────────────────────────────────────────────

    private fun validateTlsServerNameRequirements(node: ProxyNode) {
        val cleanServer = ConfigGenerator.normalizeOutboundServer(node.server)
        val usesReality = !node.publicKey.isNullOrBlank()
        if (usesReality && ConfigGenerator.isIpLiteral(cleanServer) && node.sni.isNullOrBlank()) {
            throw LocalizedException.of(R.string.error_reality_requires_sni)
        }
    }

    private fun applyDialFields(outbound: JSONObject, node: ProxyNode) {
        node.bindInterface?.takeIf { it.isNotBlank() }?.let { outbound.put("bind_interface", it) }
        node.connectTimeout?.takeIf { it.isNotBlank() }?.let { outbound.put("connect_timeout", it) }
        node.udpFragment?.let { outbound.put("udp_fragment", it) }
        node.networkStrategy?.takeIf { it.isNotBlank() }?.let { outbound.put("network_strategy", it) }
        putStringOrArray(outbound, "network_type", node.networkType)
        putStringOrArray(outbound, "fallback_network_type", node.fallbackNetworkType)
        node.fallbackDelay?.takeIf { it.isNotBlank() }?.let { outbound.put("fallback_delay", it) }
        // QUIC and Tsubasa open only UDP sockets. Retained TCP settings are used again
        // when the user switches this node back to a stream transport.
        if (node.usesUdpOnlyTransport()) return
        // AnyTLS needs an established connection before its handshake.
        if (node.type != ProxyType.ANYTLS) {
            node.tcpFastOpen?.let { outbound.put("tcp_fast_open", it) }
        }
        node.tcpMultiPath?.let { outbound.put("tcp_multi_path", it) }
        // sing-box 1.13 dial-level TCP keep-alive triplet. All optional;
        // omitting a key falls back to sing-box's defaults (5m initial /
        // 75s interval, keep-alive on).
        node.disableTcpKeepAlive?.let { outbound.put("disable_tcp_keep_alive", it) }
        node.tcpKeepAlive?.takeIf { it.isNotBlank() }?.let { outbound.put("tcp_keep_alive", it) }
        node.tcpKeepAliveInterval
            ?.takeIf { it.isNotBlank() }
            ?.let { outbound.put("tcp_keep_alive_interval", it) }
    }

    private fun applyMultiplex(outbound: JSONObject, node: ProxyNode) {
        val enabled = node.muxEnabled ?: return

        val multiplex = JSONObject()
        multiplex.put("enabled", enabled)
        if (!enabled) {
            outbound.put("multiplex", multiplex)
            return
        }
        // Preserve explicit values so native validation can reject unsupported
        // protocols and ranges instead of silently selecting defaults.
        node.muxProtocol
            ?.trim()
            ?.lowercase()
            ?.takeIf { it.isNotEmpty() }
            ?.let { multiplex.put("protocol", it) }
        node.muxMaxConnections?.let { multiplex.put("max_connections", it) }
        node.muxMinStreams?.let { multiplex.put("min_streams", it) }
        node.muxMaxStreams?.let { multiplex.put("max_streams", it) }
        node.muxPadding?.let { multiplex.put("padding", it) }

        if (node.muxBrutalEnabled != null ||
            node.muxBrutalUpMbps != null || node.muxBrutalDownMbps != null
        ) {
            val brutal = JSONObject()
                .put("enabled", node.muxBrutalEnabled ?: true)
            if (node.muxBrutalEnabled != false) {
                node.muxBrutalUpMbps?.let { brutal.put("up_mbps", it) }
                node.muxBrutalDownMbps?.let { brutal.put("down_mbps", it) }
            }
            multiplex.put("brutal", brutal)
        }

        outbound.put("multiplex", multiplex)
    }

    private fun supportsMultiplex(node: ProxyNode): Boolean {
        return when (node.type) {
            ProxyType.SHADOWSOCKS,
            ProxyType.SHADOWSOCKS_2022,
            ProxyType.VMESS,
            ProxyType.VLESS,
            ProxyType.TROJAN -> true
            ProxyType.ANYTLS,
            ProxyType.HYSTERIA2,
            ProxyType.TUIC,
            ProxyType.TSUBASA,
            ProxyType.NAIVE,
            ProxyType.SOCKS,
            ProxyType.HTTP -> false
        }
    }

    private fun buildNaiveTlsObject(node: ProxyNode): JSONObject {
        val tls = JSONObject()
            .put("enabled", true)
        node.sni?.takeIf { it.isNotBlank() }?.let { tls.put("server_name", it) }
        applyCommonTlsFields(tls, node)
        buildEchObject(node)?.let { tls.put("ech", it) }
        return tls
    }

    /**
     * Build the `tls.ech` sub-object for any TLS-bearing outbound.
     *
     * ECH (Encrypted Client Hello) is a generic TLS feature in sing-box and
     * applies equally to VMess/VLESS/Trojan/Hysteria2/TUIC/HTTP/Naive when
     * their server advertises an ECHConfig.
     */
    private fun buildEchObject(node: ProxyNode): JSONObject? {
        if (node.echEnabled == false) return JSONObject().put("enabled", false)
        val config = node.echConfig?.trim()?.takeIf { it.isNotEmpty() }
        val configPath = node.echConfigPath?.trim()?.takeIf { it.isNotEmpty() }
        val queryServerName = node.echQueryServerName?.trim()?.takeIf { it.isNotEmpty() }
        if (node.echEnabled == null && config == null && configPath == null && queryServerName == null) {
            return null
        }

        val ech = JSONObject()
            .put("enabled", node.echEnabled ?: true)
        config?.let { ech.put("config", it) }
        configPath?.let { ech.put("config_path", it) }
        queryServerName?.let { ech.put("query_server_name", it) }
        return ech
    }

    private fun buildHeaderObject(raw: String?, host: String? = null): JSONObject? {
        val headers = try {
            NodeHeaders.parse(raw) ?: JSONObject()
        } catch (error: Exception) {
            throw LocalizedException(R.string.node_edit_invalid_headers, cause = error)
        }
        host?.trim()?.takeIf { it.isNotEmpty() }?.let { hostValue ->
            if (NodeHeaders.host(headers) == null) {
                headers.put("Host", hostValue)
            }
        }
        return headers.takeIf { it.length() > 0 }
    }

    private fun buildTlsObject(
        node: ProxyNode,
        includeReality: Boolean = false
    ): JSONObject {
        val tls = JSONObject()
            .put("enabled", true)
        val sniToUse = node.sni?.takeIf { it.isNotBlank() } ?: if (includeReality) node.server else null
        sniToUse?.let { tls.put("server_name", it) }
        applyCommonTlsFields(tls, node)

        if (includeReality && !node.publicKey.isNullOrBlank()) {
            val realityObj = JSONObject()
                .put("enabled", true)
                .put("public_key", node.publicKey)
            if (!node.shortId.isNullOrBlank()) {
                realityObj.put("short_id", node.shortId)
            }
            tls.put("reality", realityObj)
        }

        // ECH applies to any TLS-bearing outbound, not just NaiveProxy.
        buildEchObject(node)?.let { tls.put("ech", it) }

        return tls
    }

    private fun applyCommonTlsFields(tls: JSONObject, node: ProxyNode) {
        node.tlsDisableSni?.let { tls.put("disable_sni", it) }
        node.tlsHandshakeTimeout?.takeIf(String::isNotBlank)?.let { tls.put("handshake_timeout", it) }
        if (node.allowInsecure) {
            tls.put("insecure", true)
        }
        node.tlsMinVersion?.takeIf { it.isNotBlank() }?.let { tls.put("min_version", it) }
        node.tlsMaxVersion?.takeIf { it.isNotBlank() }?.let { tls.put("max_version", it) }
        putStringOrArray(tls, "cipher_suites", node.tlsCipherSuites)
        putStringOrArray(tls, "curve_preferences", node.tlsCurvePreferences)
        putCredential(tls, "certificate", node.tlsCertificate, node.tlsCertificatePath)
        putStringOrArray(tls, "certificate_sha256", node.tlsCertificateSha256)
        putStringOrArray(tls, "certificate_chain_sha256", node.tlsCertificateChainSha256)
        putStringOrArray(tls, "certificate_public_key_sha256", node.tlsCertificatePublicKeySha256)
        putCredential(tls, "client_certificate", node.tlsClientCertificate, node.tlsClientCertificatePath)
        putCredential(tls, "client_key", node.tlsClientKey, node.tlsClientKeyPath)
        node.tlsFragment?.let { tls.put("fragment", it) }
        node.tlsFragmentFallbackDelay?.takeIf { it.isNotBlank() }?.let { tls.put("fragment_fallback_delay", it) }
        node.tlsRecordFragment?.let { tls.put("record_fragment", it) }
        node.tlsKernelTx?.let { tls.put("kernel_tx", it) }
        node.tlsKernelRx?.let { tls.put("kernel_rx", it) }
        val alpn = node.alpn
        if (!alpn.isNullOrBlank()) {
            val alpnArray = JSONArray()
            alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { alpnArray.put(it) }
            if (alpnArray.length() > 0) {
                tls.put("alpn", alpnArray)
            }
        }

        val supportsBrowserTls = node.hasTlsOptions() && !node.usesQuicTransport() && node.type != ProxyType.NAIVE
        val fingerprint = node.effectiveTlsFingerprint()
        if (fingerprint != null) {
            tls.put(
                "utls",
                JSONObject()
                    .put("enabled", true)
                    .put("fingerprint", fingerprint)
            )
        } else if (supportsBrowserTls && node.fingerprint != null) {
            tls.put("utls", JSONObject().put("enabled", false))
        }
    }

    private fun putCredential(tls: JSONObject, key: String, inline: String?, path: String?) {
        if (!inline.isNullOrBlank()) tls.put(key, inline)
        else path?.takeIf { it.isNotBlank() }?.let { tls.put("${key}_path", it) }
    }

    // ── Transport ───────────────────────────────────────────────────

    private fun buildTransport(node: ProxyNode, transportType: String): JSONObject {
        val transport = JSONObject()
        when (transportType.lowercase()) {
            "ws" -> {
                transport.put("type", "ws")
                normalizedTransportPath(node.transportPath)?.let { transport.put("path", it) }
                buildHeaderObject(node.transportHeaders, firstTransportHost(node))?.let {
                    transport.put("headers", it)
                }
                node.wsMaxEarlyData?.let { transport.put("max_early_data", it) }
                node.wsEarlyDataHeaderName?.takeIf { it.isNotBlank() }?.let {
                    transport.put("early_data_header_name", it)
                }
            }
            "grpc" -> {
                transport.put("type", "grpc")
                node.transportServiceName?.takeIf { it.isNotBlank() }?.let {
                    transport.put("service_name", it)
                }
                node.transportIdleTimeout?.takeIf { it.isNotBlank() }?.let { transport.put("idle_timeout", it) }
                node.transportPingTimeout?.takeIf { it.isNotBlank() }?.let { transport.put("ping_timeout", it) }
                node.grpcPermitWithoutStream?.let { transport.put("permit_without_stream", it) }
            }
            "h2", "http" -> {
                transport.put("type", "http")
                normalizedTransportPath(node.transportPath)?.let { transport.put("path", it) }
                node.transportMethod?.takeIf { it.isNotBlank() }?.let { transport.put("method", it) }
                firstTransportHost(node)?.let { hostValue ->
                    val hostArray = JSONArray()
                    hostValue.split(",")
                        .map { it.trim() }
                        .filter { it.isNotEmpty() }
                        .forEach { hostArray.put(it) }
                    if (hostArray.length() > 0) {
                        transport.put("host", hostArray)
                    }
                }
                buildHeaderObject(node.transportHeaders)?.let { transport.put("headers", it) }
                node.transportIdleTimeout?.takeIf { it.isNotBlank() }?.let { transport.put("idle_timeout", it) }
                node.transportPingTimeout?.takeIf { it.isNotBlank() }?.let { transport.put("ping_timeout", it) }
            }
            "httpupgrade" -> {
                transport.put("type", "httpupgrade")
                normalizedTransportPath(node.transportPath)?.let { transport.put("path", it) }
                firstTransportHost(node)?.let { transport.put("host", it) }
                buildHeaderObject(node.transportHeaders)?.let { transport.put("headers", it) }
            }
            "xhttp" -> {
                transport.put("type", "xhttp")
                normalizedTransportPath(node.transportPath)?.let { transport.put("path", it) }
                node.transportHost?.trim()?.takeIf { it.isNotEmpty() }?.let { transport.put("host", it) }
                node.xhttpMode?.trim()?.takeIf { it.isNotEmpty() }?.let { transport.put("mode", it) }
                node.xhttpHttpVersion?.trim()?.takeIf { it.isNotEmpty() }?.let {
                    transport.put("http_version", it)
                }
                buildHeaderObject(node.transportHeaders)?.let { transport.put("headers", it) }
                val extra = try {
                    XhttpOptions.parseExtra(node.xhttpExtra)
                } catch (error: Exception) {
                    throw LocalizedException(R.string.node_edit_invalid_xhttp_extra, cause = error)
                }
                extra?.keys()?.forEach { key ->
                    if (!transport.has(key)) {
                        transport.put(key, extra.get(key))
                    }
                }
            }
            "quic" -> {
                transport.put("type", "quic")
            }
        }
        return transport
    }

    private fun buildUdpOverTcp(enabled: Boolean?, version: Int?): Any? {
        if (enabled == false) return false
        if (enabled == null && version == null) return null
        if (version != null) {
            return JSONObject()
                .put("enabled", enabled ?: true)
                .put("version", version)
        }
        return enabled
    }

    private fun normalizedHysteriaServerPorts(serverPorts: String?): List<String> {
        return serverPorts
            ?.split(",")
            ?.mapNotNull(::normalizeHysteriaServerPortEntry)
            .orEmpty()
    }

    private fun normalizeHysteriaServerPortEntry(entry: String): String? {
        val trimmed = entry.trim()
        if (trimmed.isEmpty()) return null

        val dashRange = hysteriaPortRangePattern.matchEntire(trimmed)
        if (dashRange != null) {
            val start = dashRange.groupValues[1]
            val end = dashRange.groupValues[2]
            return "$start:$end"
        }

        return trimmed.replace(" ", "")
    }

    private fun normalizeHysteriaHopInterval(value: String): String {
        val trimmed = value.trim()
        return if (trimmed.isNotEmpty() && trimmed.all { it.isDigit() }) "${trimmed}s" else trimmed
    }

    private fun firstTransportHost(node: ProxyNode): String? {
        return node.transportHost?.takeIf { it.isNotBlank() }
            ?: node.sni?.takeIf { it.isNotBlank() }
    }

    private fun normalizedTransportPath(path: String?): String? {
        val value = path?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return if (value.startsWith("/")) value else "/$value"
    }

    private fun putStringOrArray(target: JSONObject, key: String, raw: String?) {
        val values = splitList(raw)
        when (values.size) {
            0 -> return
            1 -> target.put(key, values.first())
            else -> target.put(key, JSONArray().apply { values.forEach(::put) })
        }
    }

    private fun splitList(raw: String?): List<String> {
        return raw
            ?.replace("\r\n", "\n")
            ?.replace('\r', '\n')
            ?.split('\n', ',')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()
    }
}
