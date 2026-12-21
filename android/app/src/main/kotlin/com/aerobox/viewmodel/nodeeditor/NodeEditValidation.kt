package com.aerobox.viewmodel.nodeeditor

import com.aerobox.R
import com.aerobox.core.config.ConfigGenerator
import com.aerobox.core.config.XhttpOptions
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.effectiveTransportType
import com.aerobox.data.model.usesXhttpQuic
import java.math.BigInteger
import java.util.Base64

/** Form feedback for representable fields; the native config check remains authoritative. */
internal object NodeEditValidation {
    fun fieldError(field: NodeEditField, value: String, node: ProxyNode): Int? {
        if (field.key == "anytlsClientMetadata") {
            val metadata = node.anytlsClientMetadata.orEmpty()
            return if (metadata.any { it == '\r' || it == '\n' } || metadata.toByteArray(Charsets.UTF_8).size > 65479) {
                R.string.node_edit_invalid_anytls_metadata
            } else null
        }
        if (field.key == "vlessEncryption") {
            return if (!validVlessEncryption(node.vlessEncryption.orEmpty())) R.string.node_edit_invalid_vless_encryption else null
        }
        if (value.isEmpty()) return null
        val choices = field.choices(node)
        fun canonical(choice: String) = if (field.key == "congestionControl" && node.type == ProxyType.HYSTERIA2) choice
            else canonicalChoice(field.key, choice)
        if (choices.isNotEmpty() && canonical(value) !in choices.map(::canonical)) {
            return R.string.node_edit_invalid_choice
        }
        return when (field.key) {
            "naiveInsecureConcurrency" -> if ((value.toIntOrNull() ?: 0) == 0) R.string.node_edit_invalid_naive_concurrency else null
            "anytlsIdleSessionCheckInterval", "anytlsIdleSessionTimeout" ->
                if (wholeSeconds(value)?.let { it in 6L..0xffffffffL } != true) R.string.node_edit_invalid_anytls_duration else null
            "httpIdleTimeout", "httpPingTimeout", "transportIdleTimeout", "transportPingTimeout" ->
                if (goDurationNanos(value) == null) R.string.node_edit_invalid_duration else null
            "tlsHandshakeTimeout" -> {
                val nanos = goDurationNanos(value)
                if (nanos == null || nanos % 1_000_000 != 0L || nanos / 1_000_000 > 0xffffffffL) R.string.node_edit_invalid_tls_timeout else null
            }
            "heartbeat" -> if (wholeSeconds(value)?.let { it in 1L..30L } != true) R.string.node_edit_invalid_heartbeat else null
            "hopInterval" -> if (wholeSeconds(value, allowBare = true)?.let { it == 0L || it >= 5 } != true) R.string.node_edit_invalid_hop_interval else null
            "hopIntervalMax" -> if (wholeSeconds(value, allowBare = true) == null) R.string.node_edit_invalid_hop_interval_max else null
            "obfsPassword" -> if (node.obfsPassword.orEmpty().toByteArray(Charsets.UTF_8).size < 4) R.string.node_edit_invalid_obfs_password else null
            "obfsMinPacketSize", "obfsMaxPacketSize" -> if ((value.toIntOrNull() ?: -1) !in 0..2048) R.string.node_edit_invalid_obfs_packet_size else null
            "tsubasaPaths" -> if ((value.toIntOrNull() ?: 0) !in 1..16) R.string.node_edit_invalid_tsubasa_paths else null
            "tsubasaHop" -> if (wholeSeconds(value)?.let { it == 0L || it in 30L..86_400L } != true) R.string.node_edit_invalid_tsubasa_hop else null
            "muxMaxConnections" -> if ((value.toIntOrNull() ?: 0) > 64) R.string.node_edit_invalid_mux_connections else null
            "muxMaxStreams", "muxMinStreams" -> if ((value.toIntOrNull() ?: 0) > 128) R.string.node_edit_invalid_mux_streams else null
            "tlsCertificatePublicKeySha256" -> if (!validList(value, ::validPublicKeyPin)) R.string.node_edit_invalid_public_key_pin else null
            "tlsCertificateChainSha256" -> if (!validList(value, ::validPublicKeyPin)) R.string.node_edit_invalid_chain_pin else null
            "tlsCertificateSha256" -> if (!validList(value) { pin ->
                val hex = pin.replace(":", "").replace(" ", "")
                hex.length == 64 && hex.all { it in "0123456789abcdefABCDEF" }
            }) R.string.node_edit_invalid_certificate_pin else null
            "networkType", "fallbackNetworkType" -> if (!validList(value) {
                it in setOf("wifi", "cellular", "ethernet", "other")
            }) R.string.node_edit_invalid_network_types else null
            "xhttpExtra" -> if (runCatching { XhttpOptions.parseExtra(value) }.isFailure) R.string.node_edit_invalid_xhttp_extra else null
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
        "congestionControl" -> if (value in setOf("newreno", "reno")) "new_reno" else value
        "transportType" -> when (value) { "websocket" -> "ws"; "http-upgrade" -> "httpupgrade"; else -> value }
        else -> value
    }

    fun combinationErrors(n: ProxyNode): Map<String, Int> = buildMap {
        fun error(key: String, message: Int) { put(key, message) }
        val quic = NodeEditFields.usesQuic(n)
        val reality = NodeEditFields.usesReality(n)
        val vision = NodeEditFields.usesVision(n)
        val tlsVision = NodeEditFields.usesTlsVision(n)
        val tls = NodeEditFields.hasTls(n)
        if ((n.effectiveTransportType() == "quic" || n.usesXhttpQuic()) &&
            n.type in setOf(ProxyType.VMESS, ProxyType.VLESS) && !tls
        ) {
            error("tls", R.string.node_edit_quic_requires_tls)
        }
        if (n.effectiveTransportType() == "xhttp" && reality &&
            n.xhttpHttpVersion?.trim()?.equals("h1", ignoreCase = true) == true
        ) {
            error("xhttpHttpVersion", R.string.node_edit_xhttp_reality_h2_only)
        }
        if (n.type in setOf(ProxyType.VMESS, ProxyType.VLESS, ProxyType.TROJAN) &&
            n.effectiveTransportType() in setOf("http", "h2") && !tls) {
            for (key in listOf("transportIdleTimeout", "transportPingTimeout")) {
                val value = NodeEditFields.byKey.getValue(key).read(n)
                if (value.isNotBlank() && goDurationNanos(value) != 0L) {
                    error(key, R.string.node_edit_transport_http2_timeout_required)
                }
            }
        }
        if (n.muxEnabled == true && (n.muxMaxStreams ?: 0) > 0) {
            val conflicts = listOf("muxMaxConnections" to n.muxMaxConnections, "muxMinStreams" to n.muxMinStreams)
                .filter { (_, value) -> (value ?: 0) > 0 }
            if (conflicts.isNotEmpty()) {
                error("muxMaxStreams", R.string.node_edit_mux_limits_conflict)
                conflicts.forEach { (key, _) -> error(key, R.string.node_edit_mux_limits_conflict) }
            }
        }
        if (vision) {
            if (tlsVision && (!tls || n.effectiveTransportType() != null) || n.muxEnabled == true) error("flow", R.string.node_edit_vision_transport_conflict)
            if (!n.packetEncoding.isNullOrBlank() && n.packetEncoding != "xudp") error("packetEncoding", R.string.node_edit_vision_packet_encoding)
        }
        if (n.type == ProxyType.HTTP) {
            if (n.httpVersion == 2 && NodeEditFields.hasHttp1Options(n)) {
                error("httpVersion", R.string.node_edit_http2_header_conflict)
            }
            if (!NodeEditFields.usesHttp2(n)) {
                for (key in listOf("httpIdleTimeout", "httpPingTimeout")) {
                    val value = NodeEditFields.byKey.getValue(key).read(n)
                    if ((goDurationNanos(value) ?: 0) > 0) error(key, R.string.node_edit_http2_timeout_required)
                }
            }
        }
        if (n.type == ProxyType.HYSTERIA2) {
            if (n.obfsType == "gecko") {
                val minimum = n.obfsMinPacketSize?.takeUnless { it == 0 } ?: 512
                val maximum = n.obfsMaxPacketSize?.takeUnless { it == 0 } ?: 1200
                if (minimum > maximum) error("obfsMaxPacketSize", R.string.node_edit_invalid_obfs_packet_range)
            } else {
                if (n.obfsMinPacketSize != null) error("obfsMinPacketSize", R.string.node_edit_gecko_required)
                if (n.obfsMaxPacketSize != null) error("obfsMaxPacketSize", R.string.node_edit_gecko_required)
            }
            val interval = wholeSeconds(n.hopInterval.orEmpty(), allowBare = true) ?: 0
            val maximum = wholeSeconds(n.hopIntervalMax.orEmpty(), allowBare = true) ?: 0
            if (n.serverPorts.isNullOrBlank()) {
                if (interval > 0) error("hopInterval", R.string.node_edit_hopping_requires_ports)
                if (maximum > 0) error("hopIntervalMax", R.string.node_edit_hopping_requires_ports)
            } else if (maximum > 0 && maximum < (interval.takeIf { it != 0L } ?: 30L)) {
                error("hopIntervalMax", R.string.node_edit_invalid_hop_interval_max)
            }
        }
        if (!NodeEditFields.canUseKernelTls(n)) {
            if (n.tlsKernelTx == true) error("tlsKernelTx", R.string.node_edit_kernel_tls_conflict)
            if (n.tlsKernelRx == true) error("tlsKernelRx", R.string.node_edit_kernel_tls_conflict)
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
                    "tlsCertificate", "tlsCertificatePath", "tlsCertificatePublicKeySha256", "tlsCertificateSha256", "tlsCertificateChainSha256",
                    "tlsClientCertificate", "tlsClientCertificatePath", "tlsClientKey", "tlsClientKeyPath")) {
                    if (NodeEditFields.byKey.getValue(key).read(n).isNotBlank()) error(key, R.string.node_edit_reality_tls_conflict)
                }
                if (n.allowInsecure) error("allowInsecure", R.string.node_edit_reality_tls_conflict)
            }
            val ech = NodeEditFields.usesEch(n)
            if (ech) {
                if (reality || n.tlsDisableSni == true) error("echEnabled", R.string.node_edit_ech_conflict)
                val serverName = n.sni?.takeIf(String::isNotBlank) ?: n.server
                if (ConfigGenerator.isIpLiteral(serverName.trim())) error("sni", R.string.node_edit_ech_requires_sni)
            }
            val minVersion = n.tlsMinVersion ?: "1.2"
            val maxVersion = n.tlsMaxVersion ?: "1.3"
            if (!reality && n.type != ProxyType.NAIVE && (minVersion > maxVersion ||
                    (quic || tlsVision || ech) && maxVersion < "1.3")) {
                error("tlsMaxVersion", R.string.node_edit_tls_version_conflict)
            }
            if (!n.tlsCertificate.isNullOrBlank() || !n.tlsCertificatePath.isNullOrBlank()) {
                for (key in listOf("tlsCertificatePublicKeySha256", "tlsCertificateSha256", "tlsCertificateChainSha256")) {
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
        if (n.type == ProxyType.TSUBASA) {
            if (n.tsubasaLook == "quic") {
                if (n.tsubasaObfs == true) error("tsubasaObfs", R.string.node_edit_tsubasa_look_conflict)
                if (n.tsubasaPq == false) error("tsubasaPq", R.string.node_edit_tsubasa_look_conflict)
            } else if (!n.sni.isNullOrBlank()) {
                error("sni", R.string.node_edit_tsubasa_sni_requires_look)
            }
        }
        if (NodeEditFields.byKey.getValue("muxEnabled").visible(n) && n.muxEnabled == true &&
            (n.muxBrutalEnabled == true || n.muxBrutalEnabled == null &&
                (n.muxBrutalUpMbps != null || n.muxBrutalDownMbps != null))) {
            if ((n.muxBrutalUpMbps ?: 0) <= 0) error("muxBrutalUpMbps", R.string.node_edit_brutal_bandwidth_required)
            if ((n.muxBrutalDownMbps ?: 0) <= 0) error("muxBrutalDownMbps", R.string.node_edit_brutal_bandwidth_required)
        }
        if (n.type in setOf(ProxyType.VMESS, ProxyType.VLESS, ProxyType.TROJAN) && n.effectiveTransportType() == "ws" &&
            !n.wsEarlyDataHeaderName.isNullOrBlank() && (n.wsMaxEarlyData ?: 0) <= 0) {
            error("wsEarlyDataHeaderName", R.string.node_edit_ws_early_data_conflict)
        }
        val policy = !n.networkStrategy.isNullOrBlank() || splitList(n.networkType.orEmpty()).isNotEmpty() ||
            splitList(n.fallbackNetworkType.orEmpty()).isNotEmpty() || !n.fallbackDelay.isNullOrBlank()
        if (policy) {
            if (!n.bindInterface.isNullOrBlank()) error("bindInterface", R.string.node_edit_network_policy_conflict)
            if (!NodeEditFields.usesUdpOnly(n) && n.type != ProxyType.ANYTLS && n.tcpFastOpen == true) error("tcpFastOpen", R.string.node_edit_network_policy_conflict)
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

    // Only syntax is checked here; native validation also checks the public keys cryptographically.
    private fun validVlessEncryption(value: String): Boolean {
        if (value.isEmpty() || value == "none") return true
        val tokens = value.split('.')
        if (tokens.size < 4 || tokens[0] != "mlkem768x25519plus" ||
            tokens[1] !in setOf("native", "xorpub", "random") || tokens[2] !in setOf("0rtt", "1rtt")) return false
        var keyStart = 3
        while (keyStart < tokens.size && tokens[keyStart].length < 20) keyStart++
        if (keyStart == tokens.size) return false
        var maxLength = 0L
        var maxGap = 0L
        for ((index, token) in tokens.subList(3, keyStart).withIndex()) {
            val parts = token.split('-')
            if (parts.size != 3 || parts.any { it.isEmpty() || it.any { char -> char !in '0'..'9' } }) return false
            val (probability, minimum, maximum) = parts.map { it.toLongOrNull() ?: return false }
            if (probability > 100 || minimum > maximum || maximum > 0xffffffffL ||
                index == 0 && (probability != 100L || minimum < 35)) return false
            if (index % 2 == 0) maxLength += maximum else maxGap += maximum
            if (maxLength > 65553 || maxGap > 30000) return false
        }
        return tokens.drop(keyStart).all { token ->
            token.length in setOf(43, 1579) && runCatching {
                val decoded = Base64.getUrlDecoder().decode(token)
                decoded.size in setOf(32, 1184) && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == token
            }.getOrDefault(false)
        }
    }

    // Match the converter's exact Go-style nanosecond parser before applying field-specific bounds.
    private fun goDurationNanos(raw: String): Long? {
        val value = raw.removePrefix("+")
        if (value == "0") return 0
        if (value.isEmpty() || value.toByteArray(Charsets.UTF_8).size > 256) return null
        val component = Regex("([0-9]+(?:\\.[0-9]+)?|\\.[0-9]+)(ns|us|µs|μs|ms|s|m|h)")
        var offset = 0
        var total = BigInteger.ZERO
        while (offset < value.length) {
            val part = component.find(value, offset)?.takeIf { it.range.first == offset } ?: return null
            val number = part.groupValues[1]
            val multiplier = when (part.groupValues[2]) {
                "ns" -> 1L
                "us", "µs", "μs" -> 1_000L
                "ms" -> 1_000_000L
                "s" -> 1_000_000_000L
                "m" -> 60_000_000_000L
                else -> 3_600_000_000_000L
            }.toBigInteger()
            val whole = number.substringBefore('.').ifEmpty { "0" }.toBigInteger()
            val fraction = number.substringAfter('.', "")
            if (fraction.length > 18) return null
            total += whole * multiplier
            if (fraction.isNotEmpty()) {
                val scaled = fraction.toBigInteger() * multiplier
                val divisor = BigInteger.TEN.pow(fraction.length)
                if (scaled % divisor != BigInteger.ZERO) return null
                total += scaled / divisor
            }
            if (total > Long.MAX_VALUE.toBigInteger()) return null
            offset = part.range.last + 1
        }
        return total.toLong()
    }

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
