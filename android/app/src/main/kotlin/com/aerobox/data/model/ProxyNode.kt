package com.aerobox.data.model

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import java.util.Locale

enum class ProxyType {
    SHADOWSOCKS,
    SHADOWSOCKS_2022,
    VMESS,
    VLESS,
    TROJAN,
    ANYTLS,
    HYSTERIA2,
    TUIC,
    TSUBASA,
    NAIVE,
    SOCKS,
    HTTP;

    fun displayName(): String {
        if (this == ANYTLS) return "AnyTLS"
        return name
            .lowercase(Locale.ROOT)
            .split('_')
            .joinToString(" ") { token ->
                token.replaceFirstChar { ch ->
                    if (ch.isLowerCase()) ch.titlecase(Locale.ROOT) else ch.toString()
                }
            }
    }
}

object NodeLatencyState {
    const val UNTESTED = -1
    const val TESTING = -2
    const val FAILED = -3
}

@Entity(
    tableName = "proxy_nodes",
    indices = [Index(value = ["subscriptionId"])]
)
data class ProxyNode(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val type: ProxyType,
    val server: String,
    val port: Int,
    val bindInterface: String? = null,
    val connectTimeout: String? = null,
    val tcpFastOpen: Boolean? = null,
    val tcpMultiPath: Boolean? = null,
    val udpFragment: Boolean? = null,
    val networkStrategy: String? = null,
    val networkType: String? = null,
    val fallbackNetworkType: String? = null,
    val fallbackDelay: String? = null,
    val uuid: String? = null,
    // VMess-specific
    val globalPadding: Boolean? = null,
    val authenticatedLength: Boolean? = null,
    val password: String? = null,
    val method: String? = null,
    val flow: String? = null,
    val vlessEncryption: String? = null,
    val security: String? = null,
    val network: String? = null,
    val transportType: String? = null,
    val tls: Boolean = false,
    val sni: String? = null,
    val transportHost: String? = null,
    val transportPath: String? = null,
    val transportMethod: String? = null,
    val transportHeaders: String? = null,
    val transportIdleTimeout: String? = null,
    val transportPingTimeout: String? = null,
    val grpcPermitWithoutStream: Boolean? = null,
    val transportServiceName: String? = null,
    val wsMaxEarlyData: Int? = null,
    val wsEarlyDataHeaderName: String? = null,
    val xhttpMode: String? = null,
    val xhttpHttpVersion: String? = null,
    val xhttpExtra: String? = null,
    val alpn: String? = null,
    val tlsDisableSni: Boolean? = null,
    val tlsHandshakeTimeout: String? = null,
    val tlsMinVersion: String? = null,
    val tlsMaxVersion: String? = null,
    val tlsCipherSuites: String? = null,
    val tlsCurvePreferences: String? = null,
    val tlsCertificateSha256: String? = null,
    val tlsCertificateChainSha256: String? = null,
    val tlsCertificatePublicKeySha256: String? = null,
    val tlsClientCertificate: String? = null,
    val tlsClientCertificatePath: String? = null,
    val tlsClientKey: String? = null,
    val tlsClientKeyPath: String? = null,
    val tlsFragment: Boolean? = null,
    val tlsFragmentFallbackDelay: String? = null,
    val tlsRecordFragment: Boolean? = null,
    val tlsKernelTx: Boolean? = null,
    val tlsKernelRx: Boolean? = null,
    // null uses the protocol default; an empty string explicitly disables browser TLS.
    val fingerprint: String? = null,
    val publicKey: String? = null,
    val shortId: String? = null,
    val packetEncoding: String? = null,
    val subscriptionId: Long = 0,
    val latency: Int = NodeLatencyState.UNTESTED,
    val createdAt: Long = System.currentTimeMillis(),
    // SOCKS/HTTP auth
    val username: String? = null,
    val httpVersion: Int? = null,
    val httpDisableVersionFallback: Boolean? = null,
    val httpIdleTimeout: String? = null,
    val httpPingTimeout: String? = null,
    val allowInsecure: Boolean = false,
    // Shadowsocks SIP003
    val plugin: String? = null,
    val pluginOpts: String? = null,
    val udpOverTcpEnabled: Boolean? = null,
    val udpOverTcpVersion: Int? = null,
    // AnyTLS session pool
    val anytlsIdleSessionCheckInterval: String? = null,
    val anytlsIdleSessionTimeout: String? = null,
    val anytlsMinIdleSession: Int? = null,
    val anytlsClientMetadata: String? = null,
    val anytlsDisableReuse: Boolean? = null,
    // Hysteria2
    val obfsType: String? = null,
    val obfsPassword: String? = null,
    val obfsMinPacketSize: Int? = null,
    val obfsMaxPacketSize: Int? = null,
    val serverPorts: String? = null,
    val hopInterval: String? = null,
    val hopIntervalMax: String? = null,
    val hysteria2DisableLossCompensation: Boolean? = null,
    val upMbps: Int? = null,
    val downMbps: Int? = null,
    // Shared multiplex
    val muxEnabled: Boolean? = null,
    // Multiplex tuning. sing-box accepts smux/yamux/h2mux for `protocol`.
    val muxProtocol: String? = null,
    val muxMaxConnections: Int? = null,
    val muxMinStreams: Int? = null,
    val muxMaxStreams: Int? = null,
    val muxPadding: Boolean? = null,
    val muxBrutalEnabled: Boolean? = null,
    val muxBrutalUpMbps: Int? = null,
    val muxBrutalDownMbps: Int? = null,
    // TUIC-specific
    val congestionControl: String? = null,
    val udpRelayMode: String? = null,
    val udpOverStream: Boolean? = null,
    val zeroRttHandshake: Boolean? = null,
    val heartbeat: String? = null,
    // Tsubasa-specific
    val tsubasaObfs: Boolean? = null,
    val tsubasaObfsMode: String? = null,
    val tsubasaLook: String? = null,
    val tsubasaFec: Boolean? = null,
    val tsubasaPaths: Int? = null,
    val tsubasaPq: Boolean? = null,
    val tsubasaHop: String? = null,
    // Naive-specific
    val naiveProtocol: String? = null,
    val naiveExtraHeaders: String? = null,
    val naiveInsecureConcurrency: Int? = null,
    val naiveStreamReceiveWindow: String? = null,
    val naiveQuicSessionReceiveWindow: String? = null,
    // Shared TLS certificate / ECH fields.
    val tlsCertificate: String? = null,
    val tlsCertificatePath: String? = null,
    val echEnabled: Boolean? = null,
    val echConfig: String? = null,
    val echConfigPath: String? = null,
    val echQueryServerName: String? = null,
    // Dial-level TCP keep-alive (sing-box 1.13). All optional; sing-box
    // has sane defaults (5m initial, 75s interval).
    val disableTcpKeepAlive: Boolean? = null,
    val tcpKeepAlive: String? = null,
    val tcpKeepAliveInterval: String? = null
)

internal val supportedProxyNetworks = setOf("tcp", "udp")
internal val supportedProxyTransports = listOf("ws", "grpc", "http", "h2", "httpupgrade", "xhttp", "quic")

private fun String?.normalizedProxyField(): String? {
    val normalized = this
        ?.trim()
        ?.lowercase(Locale.ROOT)
        ?.takeIf { it.isNotEmpty() }
        ?: return null
    return when (normalized) {
        "websocket" -> "ws"
        "http-upgrade" -> "httpupgrade"
        else -> normalized
    }
}

fun ProxyNode.effectiveEnabledNetwork(): String? {
    return network
        .normalizedProxyField()
        ?.takeIf { it in supportedProxyNetworks }
}

fun ProxyNode.effectiveTransportType(): String? {
    return transportType
        .normalizedProxyField()
        ?.takeIf { it in supportedProxyTransports }
}

fun ProxyNode.usesXhttpQuic(): Boolean {
    if (effectiveTransportType() != "xhttp") return false
    val version = xhttpHttpVersion?.trim()?.lowercase(Locale.ROOT).orEmpty()
    if (version == "h3") return true
    if (version.isNotEmpty() && version != "auto") return false
    val alpns = alpn
        ?.split(",")
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        .orEmpty()
    return alpns == listOf("h3")
}

fun ProxyNode.usesQuicTransport(): Boolean = when (type) {
    ProxyType.HYSTERIA2, ProxyType.TUIC -> true
    ProxyType.NAIVE -> naiveProtocol.equals("quic", true) || transportType.equals("quic", true)
    ProxyType.VMESS, ProxyType.VLESS, ProxyType.TROJAN ->
        effectiveTransportType() == "quic" || usesXhttpQuic()
    ProxyType.SHADOWSOCKS, ProxyType.SHADOWSOCKS_2022 ->
        plugin == "v2ray-plugin" && pluginOption(pluginOpts, "mode") == "quic"
    else -> false
}

fun ProxyNode.usesUdpOnlyTransport(): Boolean =
    usesQuicTransport() || type == ProxyType.TSUBASA

/** SIP003 escapes delimiters; the first occurrence of an option wins. */
private fun pluginOption(raw: String?, name: String): String? {
    val key = StringBuilder()
    val value = StringBuilder()
    var inValue = false
    var escaped = false
    for (character in raw.orEmpty() + ";") {
        if (escaped) {
            (if (inValue) value else key).append(character)
            escaped = false
        } else when (character) {
            '\\' -> escaped = true
            ';' -> {
                if (key.toString() == name) return if (inValue) value.toString() else "1"
                key.clear()
                value.clear()
                inValue = false
            }
            '=' -> if (inValue) value.append(character) else inValue = true
            else -> (if (inValue) value else key).append(character)
        }
    }
    return null
}
