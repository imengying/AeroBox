package com.aerobox.data.model

import java.util.Locale

private fun String?.identityValue(): String = this.orEmpty()

private fun String?.normalizedTokenValue(): String = this?.trim()?.lowercase(Locale.ROOT).orEmpty()

private fun String?.normalizedPathValue(): String {
    val value = identityValue()
    if (value.isEmpty()) return ""
    return if (value.startsWith("/")) value else "/$value"
}

private fun String.normalizedServerValue(): String {
    val value = trim()
        .removePrefix("[")
        .removeSuffix("]")
    val zoneSeparator = value.indexOf('%')
    if (zoneSeparator < 0) return value.lowercase(Locale.ROOT)
    val address = value.substring(0, zoneSeparator).lowercase(Locale.ROOT)
    val zone = value.substring(zoneSeparator + 1)
    return "$address%$zone"
}

private fun StringBuilder.add(value: String) {
    append(value.length)
    append(':')
    append(value)
}

fun ProxyNode.connectionFingerprint(includeName: Boolean = true): String =
    buildString(320) {
        if (includeName) add(name.identityValue())
        add(type.name)
        add(server.normalizedServerValue())
        add(port.toString())
        add(bindInterface.identityValue())
        add(connectTimeout.identityValue())
        add(tcpFastOpen?.toString().identityValue())
        add(tcpMultiPath?.toString().identityValue())
        add(udpFragment?.toString().identityValue())
        add(networkStrategy.normalizedTokenValue())
        add(networkType.normalizedTokenValue())
        add(fallbackNetworkType.normalizedTokenValue())
        add(fallbackDelay.identityValue())
        add(uuid.normalizedTokenValue())
        add(globalPadding?.toString().identityValue())
        add(authenticatedLength?.toString().identityValue())
        add(password.identityValue())
        add(method.normalizedTokenValue())
        add(flow.normalizedTokenValue())
        add(vlessEncryption.identityValue())
        add(security.normalizedTokenValue())
        add(effectiveEnabledNetwork().normalizedTokenValue())
        add(effectiveTransportType().normalizedTokenValue())
        add(tls.toString())
        add(sni.normalizedTokenValue())
        add(transportHost.normalizedTokenValue())
        add(transportPath.normalizedPathValue())
        add(transportMethod.identityValue())
        add(transportHeaders.identityValue())
        add(transportIdleTimeout.identityValue())
        add(transportPingTimeout.identityValue())
        add(grpcPermitWithoutStream?.toString().identityValue())
        add(transportServiceName.identityValue())
        add(wsMaxEarlyData?.toString().identityValue())
        add(wsEarlyDataHeaderName.normalizedTokenValue())
        add(xhttpMode.normalizedTokenValue())
        add(xhttpHttpVersion.normalizedTokenValue())
        add(xhttpExtra.identityValue())
        add(alpn.identityValue())
        add(tlsDisableSni?.toString().identityValue())
        add(tlsHandshakeTimeout.identityValue())
        add(tlsMinVersion.normalizedTokenValue())
        add(tlsMaxVersion.normalizedTokenValue())
        add(tlsCipherSuites.identityValue())
        add(tlsCurvePreferences.identityValue())
        add(tlsCertificateSha256.normalizedTokenValue())
        add(tlsCertificateChainSha256.identityValue())
        add(tlsCertificatePublicKeySha256.identityValue())
        add(tlsClientCertificate.identityValue())
        add(tlsClientCertificatePath.identityValue())
        add(tlsClientKey.identityValue())
        add(tlsClientKeyPath.identityValue())
        add(tlsFragment?.toString().identityValue())
        add(tlsFragmentFallbackDelay.identityValue())
        add(tlsRecordFragment?.toString().identityValue())
        add(tlsKernelTx?.toString().identityValue())
        add(tlsKernelRx?.toString().identityValue())
        add(effectiveTlsFingerprint().normalizedTokenValue())
        add(publicKey.identityValue())
        add(shortId.identityValue())
        add(mldsa65Verify.identityValue())
        add(packetEncoding.normalizedTokenValue())
        add(username.identityValue())
        add(httpVersion?.toString().identityValue())
        add(httpDisableVersionFallback?.toString().identityValue())
        add(httpIdleTimeout.identityValue())
        add(httpPingTimeout.identityValue())
        add(allowInsecure.toString())
        add(plugin.identityValue())
        add(pluginOpts.identityValue())
        add(udpOverTcpEnabled?.toString().identityValue())
        add(udpOverTcpVersion?.toString().identityValue())
        add(anytlsIdleSessionCheckInterval.identityValue())
        add(anytlsIdleSessionTimeout.identityValue())
        add(anytlsMinIdleSession?.toString().identityValue())
        add(anytlsClientMetadata.identityValue())
        add(anytlsDisableReuse?.toString().identityValue())
        add(obfsType.normalizedTokenValue())
        add(obfsPassword.identityValue())
        add(obfsMinPacketSize?.toString().identityValue())
        add(obfsMaxPacketSize?.toString().identityValue())
        add(serverPorts.identityValue())
        add(hopInterval.identityValue())
        add(hopIntervalMax.identityValue())
        add(hysteria2DisableLossCompensation?.toString().identityValue())
        add(upMbps?.toString().identityValue())
        add(downMbps?.toString().identityValue())
        add(muxEnabled?.toString().identityValue())
        add(muxProtocol.normalizedTokenValue())
        add(muxMaxConnections?.toString().identityValue())
        add(muxMinStreams?.toString().identityValue())
        add(muxMaxStreams?.toString().identityValue())
        add(muxPadding?.toString().identityValue())
        add(muxBrutalEnabled?.toString().identityValue())
        add(muxBrutalUpMbps?.toString().identityValue())
        add(muxBrutalDownMbps?.toString().identityValue())
        add(congestionControl.normalizedTokenValue())
        add(udpRelayMode.normalizedTokenValue())
        add(udpOverStream?.toString().identityValue())
        add(zeroRttHandshake?.toString().identityValue())
        add(heartbeat.identityValue())
        add(tsubasaObfs?.toString().identityValue())
        add(tsubasaObfsMode.normalizedTokenValue())
        add(tsubasaLook.normalizedTokenValue())
        add(tsubasaFec?.toString().identityValue())
        add(tsubasaPaths?.toString().identityValue())
        add(tsubasaPq?.toString().identityValue())
        add(tsubasaHop.identityValue())
        add(tsubasaAlso.identityValue())
        add(tsubasaPorts.identityValue())
        add(naiveProtocol.normalizedTokenValue())
        add(naiveExtraHeaders.identityValue())
        add(naiveInsecureConcurrency?.toString().identityValue())
        add(naiveStreamReceiveWindow.identityValue())
        add(naiveQuicSessionReceiveWindow.identityValue())
        add(tlsCertificate.identityValue())
        add(tlsCertificatePath.identityValue())
        add(echEnabled?.toString().identityValue())
        add(echConfig.identityValue())
        add(echConfigPath.identityValue())
        add(echQueryServerName.normalizedTokenValue())
        add(disableTcpKeepAlive?.toString().identityValue())
        add(tcpKeepAlive.identityValue())
        add(tcpKeepAliveInterval.identityValue())
    }

internal class ProxyNodeMatcher(nodes: List<ProxyNode>) {
    class Match(val node: ProxyNode, val sameConnection: Boolean)

    private class Candidate(val node: ProxyNode) {
        val name = node.type to node.name.normalizedTokenValue()
        val fingerprint = node.connectionFingerprint(includeName = false)
        val endpoint = Triple(node.type, node.server.normalizedServerValue(), node.port)
    }

    private val candidates = nodes.map(::Candidate)
    private val byName = indexBy { it.name }
    private val byFingerprint = indexBy { it.fingerprint }
    private val byEndpoint = indexBy { it.endpoint }
    private val byNameAndEndpoint = indexBy { it.name to it.endpoint }

    private inline fun <K> indexBy(key: (Candidate) -> K): Map<K, MutableSet<Candidate>> {
        val index = HashMap<K, MutableSet<Candidate>>()
        for (candidate in candidates) {
            index.getOrPut(key(candidate)) { LinkedHashSet(2) }.add(candidate)
        }
        return index
    }

    fun takeBestMatch(node: ProxyNode): Match? {
        val name = node.name.normalizedTokenValue()
        val nameKey = node.type to name
        val endpointKey = Triple(node.type, node.server.normalizedServerValue(), node.port)
        val named = byName[nameKey]?.takeIf { name.isNotEmpty() }
        val fingerprint = node.connectionFingerprint(includeName = false)
        val exact = byFingerprint[fingerprint]
        val namedEndpoint = byNameAndEndpoint[nameKey to endpointKey]?.takeIf { name.isNotEmpty() }
        val endpoint = byEndpoint[endpointKey]
        // Preserve the original priority and insertion-order tie breaking.
        val matched = named?.singleOrNull()
            ?: exact?.firstOrNull()
            ?: namedEndpoint?.firstOrNull()
            ?: named?.firstOrNull()
            ?: endpoint?.firstOrNull()
            ?: return null

        byName[matched.name]?.remove(matched)
        byFingerprint[matched.fingerprint]?.remove(matched)
        byEndpoint[matched.endpoint]?.remove(matched)
        byNameAndEndpoint[matched.name to matched.endpoint]?.remove(matched)
        return Match(matched.node, matched.fingerprint == fingerprint)
    }
}
