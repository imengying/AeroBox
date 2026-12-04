package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.ConfigGenerator
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.effectiveTransportType
import java.util.Base64

/** Form feedback for representable fields; the native config check remains authoritative. */
internal object NodeEditValidation {
    fun fieldError(field: NodeEditField, value: String, node: ProxyNode): Int? {
        if (value.isEmpty()) return null
        val choices = if (field.key == "fingerprint") {
            // Random is resolved once in the core; only native validation can judge its ECH policy.
            listOf("", "chrome", "firefox", "edge", "qq", "safari", "ios", "android", "360", "random", "randomized")
        } else field.choices(node)
        if (choices.isNotEmpty() && canonicalChoice(field.key, value) !in choices.map { canonicalChoice(field.key, it) }) {
            return R.string.node_edit_invalid_choice
        }
        return when (field.key) {
            "alterId" -> if ((value.toIntOrNull() ?: -1) > 65535) R.string.node_edit_invalid_alter_id else null
            "anytlsIdleSessionCheckInterval", "anytlsIdleSessionTimeout" ->
                if (wholeSeconds(value)?.let { it in 6L..0xffffffffL } != true) R.string.node_edit_invalid_anytls_duration else null
            "heartbeat" -> if (wholeSeconds(value)?.let { it in 1L..30L } != true) R.string.node_edit_invalid_heartbeat else null
            "hopInterval" -> if ((wholeSeconds(value, allowBare = true) ?: -1) < 5) R.string.node_edit_invalid_hop_interval else null
            "obfsPassword" -> if (node.obfsPassword.orEmpty().toByteArray(Charsets.UTF_8).size < 4) R.string.node_edit_invalid_obfs_password else null
            "muxMaxConnections" -> if ((value.toIntOrNull() ?: 0) > 64) R.string.node_edit_invalid_mux_connections else null
            "muxMaxStreams" -> if ((value.toIntOrNull() ?: 0) > 128) R.string.node_edit_invalid_mux_streams else null
            "tlsCertificatePublicKeySha256" -> if (!validList(value, ::validPublicKeyPin)) R.string.node_edit_invalid_public_key_pin else null
            "tlsCertificateSha256" -> if (!validList(value) { pin ->
                val hex = pin.replace(":", "").replace(" ", "")
                hex.length == 64 && hex.all { it in "0123456789abcdefABCDEF" }
            }) R.string.node_edit_invalid_certificate_pin else null
            "networkType", "fallbackNetworkType" -> if (!validList(value) {
                it in setOf("wifi", "cellular", "ethernet", "other")
            }) R.string.node_edit_invalid_network_types else null
            else -> null
        }
    }

    private fun canonicalChoice(key: String, value: String): String = when (key) {
        "method" -> when (value) {
            "chacha20-poly1305" -> "chacha20-ietf-poly1305"
            "2022-blake3-chacha20-ietf-poly1305" -> "2022-blake3-chacha20-poly1305"
            else -> value
        }
        "security" -> when (value) {
            "any" -> "auto"
            "chacha20-ietf-poly1305" -> "chacha20-poly1305"
            else -> value
        }
        "fingerprint" -> when (value) {
            "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk" -> "chrome"
            else -> value
        }
        "congestionControl" -> if (value in setOf("newreno", "reno")) "new_reno" else value
        "transportType" -> when (value) { "websocket" -> "ws"; "http-upgrade" -> "httpupgrade"; else -> value }
        else -> value
    }

    fun combinationErrors(n: ProxyNode): Map<String, Int> = buildMap {
        fun error(key: String, message: Int) { put(key, message) }
        val quic = NodeEditFields.usesQuic(n)
        val reality = NodeEditFields.usesReality(n)
        val vision = NodeEditFields.usesVision(n)
        val tls = NodeEditFields.hasTls(n)
        if (n.effectiveTransportType() == "quic" && n.type in setOf(ProxyType.VMESS, ProxyType.VLESS) && !tls) {
            error("tls", R.string.node_edit_quic_requires_tls)
        }
        if (vision) {
            if (!tls || n.effectiveTransportType() != null) error("flow", R.string.node_edit_vision_transport_conflict)
            if (!n.packetEncoding.isNullOrBlank() && n.packetEncoding != "xudp") error("packetEncoding", R.string.node_edit_vision_packet_encoding)
        }
        if (tls) {
            if (n.type == ProxyType.NAIVE) {
                for (key in listOf("alpn", "fingerprint", "tlsMinVersion", "tlsMaxVersion", "tlsCipherSuites", "tlsCurvePreferences",
                    "tlsClientCertificate", "tlsClientCertificatePath", "tlsClientKey", "tlsClientKeyPath")) {
                    if (NodeEditFields.byKey.getValue(key).read(n).isNotBlank()) error(key, R.string.node_edit_unsupported_tls_option)
                }
                for (key in listOf("tlsDisableSni", "tlsFragment", "tlsRecordFragment")) {
                    if (NodeEditFields.byKey.getValue(key).read(n) == "true") error(key, R.string.node_edit_unsupported_tls_option)
                }
            }
            if (quic) {
                if (reality) error("publicKey", R.string.node_edit_quic_tls_conflict)
                if (!n.fingerprint.isNullOrBlank()) error("fingerprint", R.string.node_edit_quic_tls_conflict)
                if (n.tlsFragment == true) error("tlsFragment", R.string.node_edit_quic_tls_conflict)
                if (n.tlsRecordFragment == true) error("tlsRecordFragment", R.string.node_edit_quic_tls_conflict)
                if (!n.tlsFragmentFallbackDelay.isNullOrBlank()) error("tlsFragmentFallbackDelay", R.string.node_edit_quic_tls_conflict)
            }
            if (reality) {
                for (key in listOf("tlsDisableSni", "tlsMinVersion", "tlsMaxVersion", "tlsCipherSuites", "tlsCurvePreferences",
                    "tlsCertificate", "tlsCertificatePath", "tlsCertificatePublicKeySha256", "tlsCertificateSha256",
                    "tlsClientCertificate", "tlsClientCertificatePath", "tlsClientKey", "tlsClientKeyPath")) {
                    if (NodeEditFields.byKey.getValue(key).read(n).isNotBlank()) error(key, R.string.node_edit_reality_tls_conflict)
                }
                if (n.allowInsecure) error("allowInsecure", R.string.node_edit_reality_tls_conflict)
            }
            val ech = NodeEditFields.usesEch(n)
            if ((reality || vision) && n.fingerprint in setOf("android", "360")) {
                error("fingerprint", R.string.node_edit_fingerprint_conflict)
            }
            if (ech) {
                if (reality || n.tlsDisableSni == true) error("echEnabled", R.string.node_edit_ech_conflict)
                if (n.fingerprint in setOf("firefox", "edge", "qq", "safari", "ios", "android", "360", "randomized")) {
                    error("fingerprint", R.string.node_edit_fingerprint_conflict)
                }
                val serverName = n.sni?.takeIf(String::isNotBlank) ?: n.server
                if (ConfigGenerator.isIpLiteral(serverName.trim())) error("sni", R.string.node_edit_ech_requires_sni)
            }
            val minVersion = n.tlsMinVersion ?: "1.2"
            val maxVersion = n.tlsMaxVersion ?: "1.3"
            if (!reality && n.type != ProxyType.NAIVE && (minVersion > maxVersion ||
                    (quic || vision || ech) && maxVersion < "1.3")) {
                error("tlsMaxVersion", R.string.node_edit_tls_version_conflict)
            }
            if (!n.tlsCertificate.isNullOrBlank() || !n.tlsCertificatePath.isNullOrBlank()) {
                for (key in listOf("tlsCertificatePublicKeySha256", "tlsCertificateSha256")) {
                    if (NodeEditFields.byKey.getValue(key).read(n).isNotBlank()) error(key, R.string.node_edit_pin_root_conflict)
                }
            }
            if (n.type != ProxyType.NAIVE) {
                val certificate = !n.tlsClientCertificate.isNullOrBlank() || !n.tlsClientCertificatePath.isNullOrBlank()
                val key = !n.tlsClientKey.isNullOrBlank() || !n.tlsClientKeyPath.isNullOrBlank()
                if (certificate != key) error(if (certificate) "tlsClientKey" else "tlsClientCertificate", R.string.node_edit_client_auth_pair)
            }
        }
        if (n.type == ProxyType.TUIC && n.udpOverStream == true && !n.udpRelayMode.isNullOrBlank()) {
            error("udpOverStream", R.string.node_edit_tuic_udp_conflict)
        }
        if (n.type in setOf(ProxyType.VMESS, ProxyType.VLESS, ProxyType.TROJAN) && n.effectiveTransportType() == "ws" &&
            !n.wsEarlyDataHeaderName.isNullOrBlank() && (n.wsMaxEarlyData ?: 0) <= 0) {
            error("wsEarlyDataHeaderName", R.string.node_edit_ws_early_data_conflict)
        }
        val policy = !n.networkStrategy.isNullOrBlank() || splitList(n.networkType.orEmpty()).isNotEmpty() ||
            splitList(n.fallbackNetworkType.orEmpty()).isNotEmpty() || !n.fallbackDelay.isNullOrBlank()
        if (policy) {
            if (!n.bindInterface.isNullOrBlank()) error("bindInterface", R.string.node_edit_network_policy_conflict)
            if (!quic && n.type != ProxyType.ANYTLS && n.tcpFastOpen == true) error("tcpFastOpen", R.string.node_edit_network_policy_conflict)
        }
    }

    private fun splitList(value: String) = value.split(',', '\n', '\r').map(String::trim).filter(String::isNotEmpty)

    private fun validList(value: String, valid: (String) -> Boolean): Boolean {
        val items = splitList(value)
        return items.isNotEmpty() && items.all(valid)
    }

    private fun validPublicKeyPin(value: String) = runCatching {
        val bytes = Base64.getDecoder().decode(value)
        bytes.size == 32 && Base64.getEncoder().encodeToString(bytes) == value
    }.getOrDefault(false)

    // These protocol fields use outbound.rs seconds(), not the dialer's fractional duration parser.
    private fun wholeSeconds(value: String, allowBare: Boolean = false): Long? {
        val unit = listOf("ms", "s", "m", "h").firstOrNull(value::endsWith)
        val count = (if (unit == null) value else value.removeSuffix(unit)).toLongOrNull()?.takeIf { it >= 0 } ?: return null
        return when (unit) {
            "ms" -> if (count % 1000 == 0L) count / 1000 else null
            "s" -> count
            "m" -> count.takeIf { it <= Long.MAX_VALUE / 60 }?.times(60)
            "h" -> count.takeIf { it <= Long.MAX_VALUE / 3600 }?.times(3600)
            else -> count.takeIf { allowBare }
        }
    }
}
