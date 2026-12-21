package com.aerobox.core.subscription

import com.aerobox.core.config.XhttpOptions
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import org.json.JSONArray
import org.json.JSONObject

/** Shared typed reads keep JSON, Clash and URI options from turning invalid values into defaults. */
internal data class ImportedNodeOptions(
    val transportType: String? = null,
    val network: String? = null,
    val wsMaxEarlyData: Int? = null,
    val xhttpMode: String? = null,
    val xhttpHttpVersion: String? = null,
    val xhttpExtra: String? = null,
    val xhttpExtraHeaders: String? = null,
    val naiveInsecureConcurrency: Int? = null,
    val udpOverTcpEnabled: Boolean? = null,
    val udpOverTcpVersion: Int? = null,
    val vlessEncryption: String? = null,
    val obfsType: String? = null,
    val obfsPassword: String? = null,
    val obfsMinPacketSize: Int? = null,
    val obfsMaxPacketSize: Int? = null,
    val tlsKernelTx: Boolean? = null,
    val tlsKernelRx: Boolean? = null,
    val anytlsClientMetadata: String? = null,
    val anytlsDisableReuse: Boolean? = null,
    val httpVersion: Int? = null,
    val httpDisableVersionFallback: Boolean? = null,
    val httpIdleTimeout: String? = null,
    val httpPingTimeout: String? = null,
    val tlsHandshakeTimeout: String? = null,
    val tlsCertificateChainSha256: String? = null,
    val hysteria2DisableLossCompensation: Boolean? = null,
    val congestionControl: String? = null,
    val hopInterval: String? = null,
    val hopIntervalMax: String? = null,
    val tsubasaObfs: Boolean? = null,
    val tsubasaObfsMode: String? = null,
    val tsubasaLook: String? = null,
    val tsubasaSni: String? = null,
    val tsubasaFec: Boolean? = null,
    val tsubasaPaths: Int? = null,
    val tsubasaPq: Boolean? = null,
    val tsubasaHop: String? = null
) {
    enum class Format { JSON, CLASH, URI }
    class InvalidField(val field: String) : IllegalArgumentException(field)

    fun applyTo(node: ProxyNode): ProxyNode = node.copy(
        transportType = transportType ?: node.transportType,
        network = network ?: node.network,
        wsMaxEarlyData = wsMaxEarlyData ?: node.wsMaxEarlyData,
        transportHeaders = node.transportHeaders ?: xhttpExtraHeaders,
        xhttpMode = xhttpMode ?: node.xhttpMode,
        xhttpHttpVersion = xhttpHttpVersion ?: node.xhttpHttpVersion,
        xhttpExtra = xhttpExtra ?: node.xhttpExtra,
        naiveInsecureConcurrency = naiveInsecureConcurrency ?: node.naiveInsecureConcurrency,
        udpOverTcpEnabled = udpOverTcpEnabled ?: node.udpOverTcpEnabled,
        udpOverTcpVersion = udpOverTcpVersion ?: node.udpOverTcpVersion,
        vlessEncryption = vlessEncryption ?: node.vlessEncryption,
        obfsType = obfsType ?: node.obfsType,
        obfsPassword = obfsPassword ?: node.obfsPassword,
        obfsMinPacketSize = obfsMinPacketSize ?: node.obfsMinPacketSize,
        obfsMaxPacketSize = obfsMaxPacketSize ?: node.obfsMaxPacketSize,
        tlsKernelTx = tlsKernelTx ?: node.tlsKernelTx,
        tlsKernelRx = tlsKernelRx ?: node.tlsKernelRx,
        anytlsClientMetadata = anytlsClientMetadata ?: node.anytlsClientMetadata,
        anytlsDisableReuse = anytlsDisableReuse ?: node.anytlsDisableReuse,
        httpVersion = httpVersion ?: node.httpVersion,
        httpDisableVersionFallback = httpDisableVersionFallback ?: node.httpDisableVersionFallback,
        httpIdleTimeout = httpIdleTimeout ?: node.httpIdleTimeout,
        httpPingTimeout = httpPingTimeout ?: node.httpPingTimeout,
        tlsHandshakeTimeout = tlsHandshakeTimeout ?: node.tlsHandshakeTimeout,
        tlsCertificateChainSha256 = tlsCertificateChainSha256 ?: node.tlsCertificateChainSha256,
        hysteria2DisableLossCompensation = hysteria2DisableLossCompensation ?: node.hysteria2DisableLossCompensation,
        congestionControl = congestionControl ?: node.congestionControl,
        hopInterval = hopInterval ?: node.hopInterval,
        hopIntervalMax = hopIntervalMax ?: node.hopIntervalMax,
        tsubasaObfs = tsubasaObfs ?: node.tsubasaObfs,
        tsubasaObfsMode = tsubasaObfsMode ?: node.tsubasaObfsMode,
        tsubasaLook = tsubasaLook ?: node.tsubasaLook,
        sni = tsubasaSni ?: node.sni,
        tsubasaFec = tsubasaFec ?: node.tsubasaFec,
        tsubasaPaths = tsubasaPaths ?: node.tsubasaPaths,
        tsubasaPq = tsubasaPq ?: node.tsubasaPq,
        tsubasaHop = tsubasaHop ?: node.tsubasaHop
    )

    companion object {
        fun read(type: ProxyType, source: Any?, format: Format): ImportedNodeOptions {
            val reader = Reader(source, format)
            if (!reader.text("detour").isNullOrBlank()) throw InvalidField("detour")
            if (type == ProxyType.SOCKS) reader.validateSocksVersion()
            val network = if (format == Format.URI) reader.text("network") else reader.text("network", "net")
            val policy = UriNodeParser.normalizeEnabledNetwork(network)
            if (policy == "udp" && (type == ProxyType.HTTP || format == Format.CLASH)) throw InvalidField("network")
            val transport = reader.transport(type, network, policy)
            val xhttp = if (transport == "xhttp") reader.xhttp() else XhttpRead()
            val hopping = if (type == ProxyType.HYSTERIA2) reader.hopping() else null to null
            val udpOverTcp = when (type) {
                ProxyType.SHADOWSOCKS, ProxyType.SHADOWSOCKS_2022, ProxyType.SOCKS, ProxyType.NAIVE -> reader.udpOverTcp()
                else -> null to null
            }
            return ImportedNodeOptions(
                transportType = transport,
                network = policy.takeUnless { format == Format.CLASH },
                wsMaxEarlyData = if (transport == "ws") when (format) {
                    Format.JSON -> reader.integer("transport.max_early_data")
                    Format.CLASH -> reader.integer("ws_opts.max_early_data")
                    Format.URI -> reader.integer("ed", "max_early_data", "ws_max_early_data")
                } else null,
                xhttpMode = xhttp.mode,
                xhttpHttpVersion = xhttp.httpVersion,
                xhttpExtra = xhttp.extra,
                xhttpExtraHeaders = xhttp.headers,
                naiveInsecureConcurrency = if (type == ProxyType.NAIVE) reader.integer("insecure_concurrency") else null,
                udpOverTcpEnabled = udpOverTcp.first,
                udpOverTcpVersion = udpOverTcp.second,
                vlessEncryption = if (type == ProxyType.VLESS) reader.text("encryption") else null,
                obfsType = if (type == ProxyType.HYSTERIA2) reader.obfsType() else null,
                obfsPassword = if (type == ProxyType.HYSTERIA2) reader.text("obfs.password", "obfs_password") else null,
                obfsMinPacketSize = if (type == ProxyType.HYSTERIA2) reader.integer("obfs.min_packet_size", "obfs_min_packet_size", "minpacketsize") else null,
                obfsMaxPacketSize = if (type == ProxyType.HYSTERIA2) reader.integer("obfs.max_packet_size", "obfs_max_packet_size", "maxpacketsize") else null,
                tlsKernelTx = reader.boolean("tls.kernel_tx", "kernel_tx"),
                tlsKernelRx = reader.boolean("tls.kernel_rx", "kernel_rx"),
                anytlsClientMetadata = if (type == ProxyType.ANYTLS) reader.text("client_metadata") else null,
                anytlsDisableReuse = if (type == ProxyType.ANYTLS) reader.boolean("disable_reuse") else null,
                httpVersion = if (type == ProxyType.HTTP) reader.integer("version", "http_version") else null,
                httpDisableVersionFallback = if (type == ProxyType.HTTP) reader.boolean("disable_version_fallback") else null,
                httpIdleTimeout = if (type == ProxyType.HTTP) reader.text("idle_timeout") else null,
                httpPingTimeout = if (type == ProxyType.HTTP) reader.text("ping_timeout") else null,
                tlsHandshakeTimeout = reader.handshakeTimeout(),
                tlsCertificateChainSha256 = reader.pins(),
                hysteria2DisableLossCompensation = if (type == ProxyType.HYSTERIA2) reader.boolean("disable_loss_compensation") else null,
                congestionControl = if (type == ProxyType.HYSTERIA2) reader.text("congestion_control", "congestion_controller", "quic_congestion_control") else null,
                hopInterval = hopping.first,
                hopIntervalMax = hopping.second,
                tsubasaObfs = if (type == ProxyType.TSUBASA) reader.boolean("obfs") else null,
                tsubasaObfsMode = if (type == ProxyType.TSUBASA) reader.text("obfs_mode") else null,
                tsubasaLook = if (type == ProxyType.TSUBASA) reader.text("look") else null,
                tsubasaSni = if (type == ProxyType.TSUBASA) reader.text("sni", "servername") else null,
                tsubasaFec = if (type == ProxyType.TSUBASA) reader.boolean("fec") else null,
                tsubasaPaths = if (type == ProxyType.TSUBASA) reader.integer("paths") else null,
                tsubasaPq = if (type == ProxyType.TSUBASA) reader.boolean("pq") else null,
                tsubasaHop = if (type == ProxyType.TSUBASA) reader.text("hop", "hop_interval") else null
            )
        }
    }

    private data class XhttpRead(
        val mode: String? = null,
        val httpVersion: String? = null,
        val extra: String? = null,
        val headers: String? = null
    )

    private class Reader(val source: Any?, val format: Format) {
        fun validateSocksVersion() {
            val value = first("version") ?: return
            val valid = when (value) {
                is String -> value.trim().let { it.isEmpty() || it == "5" }
                is Int, is Long, is Short, is Byte -> value.toString() == "5"
                else -> false
            }
            if (!valid) throw InvalidField("version")
        }

        fun xhttp(): XhttpRead = when (format) {
            Format.JSON -> {
                val transportObj = lookup("transport")
                if (transportObj != null) {
                    if (transportObj !is JSONObject) throw InvalidField("transport")
                    val mode = text("transport.mode")
                    val httpVersion = text("transport.http_version")
                    val extracted = try {
                        XhttpOptions.extract(transportObj, extractHeaders = false)
                    } catch (_: Exception) {
                        throw InvalidField("transport")
                    }
                    XhttpRead(mode = mode, httpVersion = httpVersion, extra = extracted.extra)
                } else {
                    // VMess JSON links carry mode/extra at top level.
                    val mode = text("mode")
                    val httpVersion = text("http_version")
                    val extracted = try {
                        XhttpOptions.extract(lookup("extra"), extractHeaders = true)
                    } catch (_: Exception) {
                        throw InvalidField("extra")
                    }
                    XhttpRead(
                        mode = mode,
                        httpVersion = httpVersion,
                        extra = extracted.extra,
                        headers = extracted.headers
                    )
                }
            }
            Format.CLASH -> {
                val opts = lookup("xhttp_opts")
                if (opts != null && opts !is Map<*, *>) throw InvalidField("xhttp-opts")
                val mode = text("xhttp_opts.mode")
                val httpVersion = text("xhttp_opts.http_version")
                val extracted = try {
                    XhttpOptions.extract(opts, extractHeaders = false)
                } catch (_: Exception) {
                    throw InvalidField("xhttp-opts")
                }
                XhttpRead(mode = mode, httpVersion = httpVersion, extra = extracted.extra)
            }
            Format.URI -> {
                val mode = text("mode")
                val httpVersion = text("http_version")
                val extracted = try {
                    XhttpOptions.extract(text("extra"), extractHeaders = true)
                } catch (_: Exception) {
                    throw InvalidField("extra")
                }
                XhttpRead(
                    mode = mode,
                    httpVersion = httpVersion,
                    extra = extracted.extra,
                    headers = extracted.headers
                )
            }
        }

        fun text(vararg keys: String): String? = first(*keys)?.let { value ->
            value as? String ?: throw InvalidField(keys.first())
        }

        fun boolean(vararg keys: String): Boolean? = first(*keys)?.let { value ->
            if (value is Boolean) value
            else if (format == Format.URI && value is String) UriNodeParser.parseBooleanOrNull(value)
                ?: throw InvalidField(keys.first())
            else throw InvalidField(keys.first())
        }

        fun obfsType(): String? = first("obfs")?.let { value ->
            when (value) {
                is String -> value
                is JSONObject, is Map<*, *> -> text("obfs.type")
                else -> throw InvalidField("obfs.type")
            }
        }

        fun integer(vararg keys: String, textAllowed: Boolean = format == Format.URI): Int? = first(*keys)?.let { value ->
            if (value !is Number && !(textAllowed && value is String)) throw InvalidField(keys.first())
            value.toString().trim().toIntOrNull() ?: throw InvalidField(keys.first())
        }

        fun transport(type: ProxyType, network: String?, policy: String?): String? {
            val stream = type == ProxyType.VMESS || type == ProxyType.VLESS || type == ProxyType.TROJAN
            val inferred = UriNodeParser.resolveTransportType(network)
            if (!network.isNullOrBlank() && policy == null && inferred == null) throw InvalidField("network")
            val explicit = when (format) {
                Format.JSON -> if (source is JSONObject && source.has("transport")) {
                    text("transport.type") ?: throw InvalidField("transport.type")
                } else null
                Format.URI -> text("type")
                Format.CLASH -> if (stream && network.isNullOrBlank()) clashTransport() else null
            }
            val raw = UriNodeParser.firstNonBlank(explicit, network)
            val header = if (format == Format.JSON && raw.equals("tcp", true)) text("headertype", "header_type") else null
            val kind = UriNodeParser.resolveTransportType(raw, header)
            if (!explicit.isNullOrBlank() && kind == null && !explicit.equals("tcp", true)) throw InvalidField("type")
            if (inferred != null && inferred != kind) throw InvalidField("network")
            if (kind != null && !stream && !(type == ProxyType.NAIVE && kind == "quic")) throw InvalidField("transport.type")
            return kind
        }

        private fun clashTransport(): String? = when {
            lookup("ws_opts.path") != null || lookup("ws_opts.headers.host") != null || lookup("ws_path") != null -> "ws"
            lookup("grpc_opts.grpc_service_name") != null || lookup("grpc_service_name") != null -> "grpc"
            lookup("h2_opts.path") != null || lookup("h2_opts.host") != null -> "h2"
            lookup("http_opts.path") != null || lookup("http_opts.host") != null || lookup("http_opts.headers.host") != null -> "http"
            lookup("http_upgrade_path") != null || lookup("http_upgrade_host") != null -> "httpupgrade"
            lookup("xhttp_opts") != null -> "xhttp"
            else -> null
        }

        fun udpOverTcp(): Pair<Boolean?, Int?> {
            val value = first("udp_over_tcp", "uot")
            var enabled: Boolean? = null
            var version: Int? = null
            when (value) {
                null -> Unit
                is Boolean -> enabled = value
                is JSONObject, is Map<*, *> -> {
                    val options = Reader(value, format)
                    try {
                        enabled = options.boolean("enabled")
                        if (enabled == false) return false to null
                        version = options.integer("version")
                        if (version != null) enabled = true
                    } catch (error: InvalidField) {
                        throw InvalidField("udp_over_tcp.${error.field}")
                    }
                }
                is String -> {
                    if (format != Format.URI) throw InvalidField("udp_over_tcp")
                    enabled = UriNodeParser.parseBooleanOrNull(value)
                    if (enabled == null) {
                        version = value.trim().toIntOrNull() ?: throw InvalidField("udp_over_tcp")
                        enabled = true
                    }
                }
                else -> throw InvalidField("udp_over_tcp")
            }
            if (enabled == false) return false to null
            if (enabled == null && format == Format.CLASH) return null to null
            integer("udp_over_tcp_version")?.let {
                if (version != null) throw InvalidField("udp_over_tcp.version")
                version = it
            }
            version?.let { if (it !in 1..2) throw InvalidField("udp_over_tcp.version") }
            return enabled to version
        }

        fun handshakeTimeout(): String? = first("tls.handshake_timeout", "handshake_timeout", "tls_handshake_timeout")?.let { value ->
            when {
                value is String -> value
                format == Format.CLASH && value is Number -> {
                    val seconds = value.toString().toLongOrNull()?.takeIf { it >= 0 }
                        ?: throw InvalidField("tls.handshake_timeout")
                    "${seconds}s"
                }
                else -> throw InvalidField("tls.handshake_timeout")
            }
        }

        fun pins(): String? = first("tls.certificate_chain_sha256", "certificate_chain_sha256")?.let { value ->
            val pins = when (value) {
                is String -> return@let value
                is JSONArray -> (0 until value.length()).map(value::get)
                is List<*> -> value
                else -> throw InvalidField("tls.certificate_chain_sha256")
            }
            if (pins.any { it !is String || it.isBlank() }) throw InvalidField("tls.certificate_chain_sha256")
            pins.takeIf { it.isNotEmpty() }?.joinToString(",")
        }

        fun hopping(): Pair<String?, String?> {
            fun duration(key: String): String? = first(key)?.let { value ->
                if (format == Format.CLASH && value is Number) {
                    val seconds = value.toString().toLongOrNull() ?: throw InvalidField(key)
                    "${seconds}s"
                } else value as? String ?: throw InvalidField(key)
            }
            val interval = duration("hop_interval")
            val maximum = duration("hop_interval_max")
            val range = if (format == Format.CLASH) interval?.let { Regex("([0-9]+)\\s*-\\s*([0-9]+)").matchEntire(it.trim()) } else null
            if (range != null) {
                if (maximum != null) throw InvalidField("hop_interval_max")
                return "${range.groupValues[1]}s" to "${range.groupValues[2]}s"
            }
            return interval to maximum
        }

        private fun first(vararg keys: String): Any? {
            val values = keys.mapNotNull(::lookup)
            if (values.size > 1) throw InvalidField(keys.first())
            return values.singleOrNull()
        }

        private fun lookup(path: String): Any? {
            var current = source
            for (name in path.split('.')) {
                val matches = when (val parent = current) {
                    is JSONObject -> parent.keys().asSequence().filter { normalize(it) == name }.map(parent::opt).toList()
                    is Map<*, *> -> parent.entries.filter { normalize(it.key.toString()) == name }.map { it.value }
                    else -> emptyList()
                }.filter { it != null && it != JSONObject.NULL }
                if (matches.size > 1) throw InvalidField(path)
                current = matches.singleOrNull()
            }
            return current
        }

        private fun normalize(key: String) = key.lowercase().replace('-', '_')
    }
}
