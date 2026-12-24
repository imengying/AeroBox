package com.aerobox.core.`native`

import org.json.JSONArray
import org.json.JSONObject

/** Run these blocking calls on a service worker, never the Android main thread. */
object RustCoreNative {
    init { System.loadLibrary("aerobox") }

    /** Callbacks can run on Rust workers. Only the one-way completeDnsQuery
     * completion below may reenter JNI; never call lifecycle methods here. */
    interface PlatformCallbacks {
        fun protect(fd: Int): Boolean
        /** JSON array of physical-network DNS IPs or IP:port endpoints. */
        fun dnsServers(): String
        fun supportsSystemDns(): Boolean
        fun startDnsQuery(id: Long, generation: Long, networkHandle: Long, message: ByteArray)
        fun cancelDnsQuery(id: Long)
        /** Original TUN tuple. Diagnostic JSON null or {uid, packages}; never resolve hostnames. */
        fun connectionOwner(ipProtocol: Int, source: String, sourcePort: Int, destination: String, destinationPort: Int): String = "null"
        /** Coherent non-VPN inventory; u64 handles/generations are JSON integers. */
        fun physicalNetworks(): String
        /** Long arguments carry the exact u64 bit pattern returned in the inventory. */
        fun protectOnNetwork(fd: Int, generation: Long, handle: Long): Boolean
    }

    // One-way DNS completion is allowed from platform callback threads. It only
    // resolves the native query token and never acquires Host lifecycle locks.
    @JvmStatic private external fun nativeDnsQueryComplete(
        id: Long, answer: ByteArray?, rcode: Int, errno: Int, message: String?
    )
    internal fun completeDnsQuery(id: Long, answer: ByteArray?, rcode: Int, errno: Int, message: String?) =
        nativeDnsQueryComplete(id, answer, rcode, errno, message)

    @JvmStatic private external fun nativeInit(level: String, storageDirectory: String): String
    @JvmStatic private external fun nativeCheck(config: String): String
    @JvmStatic private external fun nativeTunOptions(config: String): String
    @JvmStatic private external fun nativeValidateRuleSetFile(path: String): String
    @JvmStatic private external fun nativeParseSubscription(
        content: String,
        stripLocalPaths: Boolean,
        nowMillis: Long,
        tzOffsetSecs: Int
    ): String
    @JvmStatic private external fun nativeParseSubscriptionMetadata(
        source: String,
        sourceUrl: String?,
        headersJson: String?
    ): String
    @JvmStatic private external fun nativeIsValidRemoteSubscriptionUrl(url: String): String
    @JvmStatic private external fun nativeDeriveSubscriptionName(url: String): String
    @JvmStatic private external fun nativeParseDnsServer(address: String, mode: String): String
    @JvmStatic private external fun nativeParseXhttpExtra(raw: String, strict: Boolean): String
    @JvmStatic private external fun nativeParseDuration(raw: String, mode: String): String
    @JvmStatic private external fun nativeValidateVlessEncryption(raw: String): String
    @JvmStatic private external fun nativeParseSip003Option(raw: String, name: String): String
    @JvmStatic private external fun nativeBuildProxyOutbound(flatNodeJson: String, dnsDirectTag: String): String
    @JvmStatic private external fun nativeParseCanonicalOutbounds(content: String): String
    @JvmStatic private external fun nativeStart(config: String, tunFd: Int, platform: PlatformCallbacks): String
    @JvmStatic private external fun nativeStop(): String
    @JvmStatic private external fun nativeNetworkChanged(): String
    @JvmStatic private external fun nativeTrafficCounters(): LongArray?
    @JvmStatic private external fun nativeConnections(): String
    @JvmStatic private external fun nativeCloseConnection(id: String): String
    @JvmStatic private external fun nativeCloseAllConnections(): String
    @JvmStatic private external fun nativeBeginProbe(): String
    @JvmStatic private external fun nativeCancelProbe(request: Long): String
    @JvmStatic private external fun nativeUrlTestConfig(request: Long, config: String, name: String, url: String, timeoutMs: Long, platform: PlatformCallbacks): String
    @JvmStatic private external fun nativeDrainLogs(): Array<String>

    private fun value(response: String): Any? {
        val json = JSONObject(response)
        check(json.getBoolean("ok")) { json.optString("error", "Native core failed") }
        return json.opt("value").takeUnless { it === JSONObject.NULL }
    }

    /** Match the App's error-only log policy; storage also allows offline configuration checks. */
    fun initialize(level: String = "error", storage: java.io.File): JSONObject =
        value(nativeInit(level, storage.absolutePath)) as JSONObject

    /** Reports deferredRemoteRules; their contents are checked during start. */
    fun checkConfig(configJson: String): JSONObject = value(nativeCheck(configJson)) as JSONObject
    fun tunOptions(configJson: String): RustTunOptions =
        RustTunOptions.fromJson(value(nativeTunOptions(configJson)) as JSONObject)
    /** Fully parse and compile an SRS file; run on IO before installing it. */
    fun validateRuleSetFile(file: java.io.File) { value(nativeValidateRuleSetFile(file.absolutePath)) }
    /** Parse Clash YAML, sing-box JSON, SIP008, Base64, or share URIs via Rust. */
    fun parseSubscription(
        content: String,
        stripLocalPaths: Boolean = false,
        nowMillis: Long = System.currentTimeMillis(),
        tzOffsetSecs: Int = java.time.ZoneId.systemDefault().rules
            .getOffset(java.time.Instant.ofEpochMilli(nowMillis)).totalSeconds
    ): JSONObject =
        value(nativeParseSubscription(content, stripLocalPaths, nowMillis, tzOffsetSecs)) as JSONObject
    /** Parse subscription headers and leading comments via Rust. */
    fun parseSubscriptionMetadata(source: String, sourceUrl: String?, headersJson: String?): JSONObject =
        value(nativeParseSubscriptionMetadata(source, sourceUrl, headersJson)) as JSONObject
    fun isValidRemoteSubscriptionUrl(url: String): Boolean =
        value(nativeIsValidRemoteSubscriptionUrl(url)) as Boolean
    fun deriveSubscriptionName(url: String): String? =
        value(nativeDeriveSubscriptionName(url)) as? String
    /** Parse/normalize a DNS endpoint ("raw", "remote", or "direct") via Rust. */
    fun parseDnsServer(address: String, mode: String): JSONObject =
        value(nativeParseDnsServer(address, mode)) as JSONObject
    /** Canonicalize XHTTP extra JSON via Rust (`aerobox-config`). */
    fun parseXhttpExtra(raw: String, strict: Boolean): String? =
        value(nativeParseXhttpExtra(raw, strict)) as? String
    /** Parse a duration string ("nanos", "seconds", or "seconds_bare") via Rust. */
    fun parseDuration(raw: String, mode: String): Long =
        (value(nativeParseDuration(raw, mode)) as Number).toLong()
    /** Validate a client-side VLESS encryption string via Rust (`shoes`). */
    fun validateVlessEncryption(raw: String): Boolean =
        runCatching { value(nativeValidateVlessEncryption(raw)) == true }.getOrDefault(false)
    /** Extract a single SIP003 plugin option via Rust (`aerobox-config`). */
    fun parseSip003Option(raw: String, name: String): String? =
        value(nativeParseSip003Option(raw, name)) as? String
    /** Build a canonical sing-box outbound JSON object from Android's flat node DTO via Rust (`aerobox-config`). */
    fun buildProxyOutbound(flatNodeJson: String, dnsDirectTag: String): JSONObject =
        value(nativeBuildProxyOutbound(flatNodeJson, dnsDirectTag)) as JSONObject
    /** Parse canonical sing-box outbound JSON into Android's flat node DTOs + diagnostics via Rust (`aerobox-config`). */
    fun parseCanonicalOutbounds(content: String): JSONObject =
        value(nativeParseCanonicalOutbounds(content)) as JSONObject
    /** tunFd is borrowed. Rust duplicates it; keep it open until this call returns. */
    fun start(configJson: String, tunFd: Int = -1, platform: PlatformCallbacks) {
        value(nativeStart(configJson, tunFd, platform))
    }
    fun stop() { value(nativeStop()) }
    fun networkChanged() { value(nativeNetworkChanged()) }
    fun trafficCounters(): TrafficCounters? = nativeTrafficCounters()?.let { counters ->
        check(counters.size == 2) { "Invalid native traffic snapshot" }
        TrafficCounters(counters[0], counters[1])
    }
    fun connections(): List<TrackedConnection> =
        parseTrackedConnections(value(nativeConnections()) as JSONArray)
    fun closeConnection(id: String) { value(nativeCloseConnection(id)) }
    fun closeAllConnections() { value(nativeCloseAllConnections()) }
    fun beginProbe() = (value(nativeBeginProbe()) as Number).toLong()
    fun cancelProbe(request: Long) { value(nativeCancelProbe(request)) }
    fun urlTestConfig(request: Long, configJson: String, name: String, url: String, timeoutMs: Long, platform: PlatformCallbacks) =
        (value(nativeUrlTestConfig(request, configJson, name, url, timeoutMs, platform)) as Number).toInt()
    fun drainLogs(): Array<String> = nativeDrainLogs()
}
