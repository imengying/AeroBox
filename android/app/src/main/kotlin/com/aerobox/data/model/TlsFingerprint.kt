package com.aerobox.data.model

/** Subscription policy shared with Linux; stored nodes use only these two browser choices. */
internal fun normalizeTlsFingerprint(value: String?): String? = value?.let {
    if (it.trim().equals("chrome", ignoreCase = true)) "chrome" else "firefox"
}

/** TLS fields on the outbound itself; Shadowsocks plugins own their separate TLS settings. */
internal fun ProxyNode.hasTlsOptions(): Boolean = when (type) {
    ProxyType.SHADOWSOCKS, ProxyType.SHADOWSOCKS_2022, ProxyType.SOCKS, ProxyType.TSUBASA -> false
    ProxyType.VMESS, ProxyType.HTTP -> tls
    ProxyType.VLESS -> tls || !publicKey.isNullOrBlank()
    else -> true
}

/** Null uses the protocol default; an empty stored value explicitly disables browser TLS. */
internal fun ProxyNode.effectiveTlsFingerprint(): String? {
    fingerprint?.let { return it.takeIf(String::isNotBlank)?.let(::normalizeTlsFingerprint) }
    return "firefox".takeIf { hasTlsOptions() && !usesQuicTransport() && type != ProxyType.NAIVE }
}
