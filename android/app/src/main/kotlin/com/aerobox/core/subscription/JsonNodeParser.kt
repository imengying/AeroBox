package com.aerobox.core.subscription

import com.aerobox.core.`native`.RustCoreNative
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import org.json.JSONArray
import org.json.JSONObject

internal data class NodeParseBatch(
    val nodes: List<ProxyNode>,
    val diagnostics: ParseDiagnostics = ParseDiagnostics()
)

/**
 * Thin Android adapter delegating canonical sing-box JSON parsing to the shared
 * Rust `aerobox-config` crate (`flat_node::parse_canonical_outbounds`) and
 * hydrating Room [ProxyNode] entities from flat DTOs.
 */
internal object JsonNodeParser {
    internal fun parseJsonContent(content: String): NodeParseBatch =
        decodeFlatBatch(RustCoreNative.parseCanonicalOutbounds(content))

    internal fun parseJsonArray(array: JSONArray): NodeParseBatch =
        decodeFlatBatch(RustCoreNative.parseCanonicalOutbounds(array.toString()))

    internal fun fromFlatJsonArray(array: JSONArray, ignored: JSONObject? = null): NodeParseBatch {
        val nodes = ArrayList<ProxyNode>(array.length())
        for (index in 0 until array.length()) {
            val flat = array.optJSONObject(index) ?: continue
            nodes += decodeFlatNode(flat)
        }
        return NodeParseBatch(nodes = nodes, diagnostics = decodeDiagnostics(ignored))
    }

    private fun decodeFlatBatch(batch: JSONObject): NodeParseBatch =
        fromFlatJsonArray(batch.getJSONArray("nodes"), batch.optJSONObject("ignored"))

    private fun decodeDiagnostics(ignored: JSONObject?): ParseDiagnostics {
        var diagnostics = ParseDiagnostics()
        if (ignored != null) {
            val keys = ignored.keys()
            while (keys.hasNext()) {
                val reason = keys.next()
                diagnostics = diagnostics.withIgnored(reason, ignored.optInt(reason, 0))
            }
        }
        return diagnostics
    }

    private fun decodeFlatNode(obj: JSONObject): ProxyNode = ProxyNode(
        name = obj.getString("name"),
        type = ProxyType.valueOf(obj.getString("type")),
        server = obj.getString("server"),
        port = obj.getInt("port"),
        network = optString(obj, "network"),
        bindInterface = optString(obj, "bindInterface"),
        connectTimeout = optString(obj, "connectTimeout"),
        tcpFastOpen = optBoolean(obj, "tcpFastOpen"),
        tcpMultiPath = optBoolean(obj, "tcpMultiPath"),
        udpFragment = optBoolean(obj, "udpFragment"),
        networkStrategy = optString(obj, "networkStrategy"),
        networkType = optString(obj, "networkType"),
        fallbackNetworkType = optString(obj, "fallbackNetworkType"),
        fallbackDelay = optString(obj, "fallbackDelay"),
        disableTcpKeepAlive = optBoolean(obj, "disableTcpKeepAlive"),
        tcpKeepAlive = optString(obj, "tcpKeepAlive"),
        tcpKeepAliveInterval = optString(obj, "tcpKeepAliveInterval"),
        uuid = optString(obj, "uuid"),
        globalPadding = optBoolean(obj, "globalPadding"),
        authenticatedLength = optBoolean(obj, "authenticatedLength"),
        password = optString(obj, "password"),
        username = optString(obj, "username"),
        method = optString(obj, "method"),
        flow = optString(obj, "flow"),
        vlessEncryption = optString(obj, "vlessEncryption"),
        security = optString(obj, "security"),
        packetEncoding = optString(obj, "packetEncoding"),
        transportType = optString(obj, "transportType"),
        transportHost = optString(obj, "transportHost"),
        transportPath = optString(obj, "transportPath"),
        transportMethod = optString(obj, "transportMethod"),
        transportHeaders = optString(obj, "transportHeaders"),
        transportIdleTimeout = optString(obj, "transportIdleTimeout"),
        transportPingTimeout = optString(obj, "transportPingTimeout"),
        grpcPermitWithoutStream = optBoolean(obj, "grpcPermitWithoutStream"),
        transportServiceName = optString(obj, "transportServiceName"),
        wsMaxEarlyData = optInt(obj, "wsMaxEarlyData"),
        wsEarlyDataHeaderName = optString(obj, "wsEarlyDataHeaderName"),
        xhttpMode = optString(obj, "xhttpMode"),
        xhttpHttpVersion = optString(obj, "xhttpHttpVersion"),
        xhttpExtra = optString(obj, "xhttpExtra"),
        tls = obj.optBoolean("tls", false),
        sni = optString(obj, "sni"),
        alpn = optString(obj, "alpn"),
        allowInsecure = obj.optBoolean("allowInsecure", false),
        tlsDisableSni = optBoolean(obj, "tlsDisableSni"),
        tlsHandshakeTimeout = optString(obj, "tlsHandshakeTimeout"),
        tlsMinVersion = optString(obj, "tlsMinVersion"),
        tlsMaxVersion = optString(obj, "tlsMaxVersion"),
        tlsCipherSuites = optString(obj, "tlsCipherSuites"),
        tlsCurvePreferences = optString(obj, "tlsCurvePreferences"),
        tlsCertificate = optString(obj, "tlsCertificate"),
        tlsCertificatePath = optString(obj, "tlsCertificatePath"),
        tlsCertificateSha256 = optString(obj, "tlsCertificateSha256"),
        tlsCertificateChainSha256 = optString(obj, "tlsCertificateChainSha256"),
        tlsCertificatePublicKeySha256 = optString(obj, "tlsCertificatePublicKeySha256"),
        tlsClientCertificate = optString(obj, "tlsClientCertificate"),
        tlsClientCertificatePath = optString(obj, "tlsClientCertificatePath"),
        tlsClientKey = optString(obj, "tlsClientKey"),
        tlsClientKeyPath = optString(obj, "tlsClientKeyPath"),
        tlsFragment = optBoolean(obj, "tlsFragment"),
        tlsFragmentFallbackDelay = optString(obj, "tlsFragmentFallbackDelay"),
        tlsRecordFragment = optBoolean(obj, "tlsRecordFragment"),
        tlsKernelTx = optBoolean(obj, "tlsKernelTx"),
        tlsKernelRx = optBoolean(obj, "tlsKernelRx"),
        fingerprint = optString(obj, "fingerprint"),
        publicKey = optString(obj, "publicKey"),
        shortId = optString(obj, "shortId"),
        echEnabled = optBoolean(obj, "echEnabled"),
        echConfig = optString(obj, "echConfig"),
        echConfigPath = optString(obj, "echConfigPath"),
        echQueryServerName = optString(obj, "echQueryServerName"),
        plugin = optString(obj, "plugin"),
        pluginOpts = optString(obj, "pluginOpts"),
        udpOverTcpEnabled = optBoolean(obj, "udpOverTcpEnabled"),
        udpOverTcpVersion = optInt(obj, "udpOverTcpVersion"),
        anytlsIdleSessionCheckInterval = optString(obj, "anytlsIdleSessionCheckInterval"),
        anytlsIdleSessionTimeout = optString(obj, "anytlsIdleSessionTimeout"),
        anytlsMinIdleSession = optInt(obj, "anytlsMinIdleSession"),
        anytlsClientMetadata = optString(obj, "anytlsClientMetadata"),
        anytlsDisableReuse = optBoolean(obj, "anytlsDisableReuse"),
        obfsType = optString(obj, "obfsType"),
        obfsPassword = optString(obj, "obfsPassword"),
        obfsMinPacketSize = optInt(obj, "obfsMinPacketSize"),
        obfsMaxPacketSize = optInt(obj, "obfsMaxPacketSize"),
        serverPorts = optString(obj, "serverPorts"),
        hopInterval = optString(obj, "hopInterval"),
        hopIntervalMax = optString(obj, "hopIntervalMax"),
        hysteria2DisableLossCompensation = optBoolean(obj, "hysteria2DisableLossCompensation"),
        upMbps = optInt(obj, "upMbps"),
        downMbps = optInt(obj, "downMbps"),
        muxEnabled = optBoolean(obj, "muxEnabled"),
        muxProtocol = optString(obj, "muxProtocol"),
        muxMaxConnections = optInt(obj, "muxMaxConnections"),
        muxMinStreams = optInt(obj, "muxMinStreams"),
        muxMaxStreams = optInt(obj, "muxMaxStreams"),
        muxPadding = optBoolean(obj, "muxPadding"),
        muxBrutalEnabled = optBoolean(obj, "muxBrutalEnabled"),
        muxBrutalUpMbps = optInt(obj, "muxBrutalUpMbps"),
        muxBrutalDownMbps = optInt(obj, "muxBrutalDownMbps"),
        congestionControl = optString(obj, "congestionControl"),
        udpRelayMode = optString(obj, "udpRelayMode"),
        udpOverStream = optBoolean(obj, "udpOverStream"),
        zeroRttHandshake = optBoolean(obj, "zeroRttHandshake"),
        heartbeat = optString(obj, "heartbeat"),
        tsubasaObfs = optBoolean(obj, "tsubasaObfs"),
        tsubasaObfsMode = optString(obj, "tsubasaObfsMode"),
        tsubasaLook = optString(obj, "tsubasaLook"),
        tsubasaFec = optBoolean(obj, "tsubasaFec"),
        tsubasaPaths = optInt(obj, "tsubasaPaths"),
        tsubasaPq = optBoolean(obj, "tsubasaPq"),
        tsubasaHop = optString(obj, "tsubasaHop"),
        naiveProtocol = optString(obj, "naiveProtocol"),
        naiveExtraHeaders = optString(obj, "naiveExtraHeaders"),
        naiveInsecureConcurrency = optInt(obj, "naiveInsecureConcurrency"),
        naiveStreamReceiveWindow = optString(obj, "naiveStreamReceiveWindow"),
        naiveQuicSessionReceiveWindow = optString(obj, "naiveQuicSessionReceiveWindow"),
        httpVersion = optInt(obj, "httpVersion"),
        httpDisableVersionFallback = optBoolean(obj, "httpDisableVersionFallback"),
        httpIdleTimeout = optString(obj, "httpIdleTimeout"),
        httpPingTimeout = optString(obj, "httpPingTimeout")
    )

    private fun optString(obj: JSONObject, key: String): String? =
        if (!obj.has(key) || obj.isNull(key)) null else obj.opt(key) as? String

    private fun optBoolean(obj: JSONObject, key: String): Boolean? =
        if (!obj.has(key) || obj.isNull(key)) null else obj.opt(key) as? Boolean

    private fun optInt(obj: JSONObject, key: String): Int? =
        if (!obj.has(key) || obj.isNull(key)) null else (obj.opt(key) as? Number)?.toInt()
}
