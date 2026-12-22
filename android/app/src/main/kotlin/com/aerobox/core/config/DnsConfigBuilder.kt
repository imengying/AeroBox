package com.aerobox.core.config

import android.content.Context
import com.aerobox.R
import com.aerobox.core.errors.LocalizedException
import com.aerobox.core.`native`.RustCoreNative
import com.aerobox.data.model.IPv6Mode
import com.aerobox.data.model.RoutingMode
import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the DNS section of the Android configuration document.
 * Endpoint parsing and normalization delegate to the shared Rust `aerobox-config` crate.
 */
internal object DnsConfigBuilder {
    internal data class DnsServerSpec(
        val type: String,
        val server: String,
        val serverPort: Int,
        val path: String? = null
    )

    fun buildDns(
        remoteDns: String,
        directDns: String,
        routingMode: RoutingMode,
        enableGeoCnDomainRule: Boolean,
        ipv6Mode: IPv6Mode,
        serverDomainHint: String? = null
    ): JSONObject {
        val localResolverServer = JSONObject()
            .put("type", "local")
            .put("tag", ConfigGenerator.DNS_LOCAL_TAG)

        val directServer = buildDnsServer(
            tag = ConfigGenerator.DNS_DIRECT_TAG,
            spec = parseDnsServer(directDns, mode = "direct"),
            resolverTag = ConfigGenerator.DNS_LOCAL_TAG
        )

        if (routingMode == RoutingMode.DIRECT) {
            return JSONObject()
                .put("servers", JSONArray().put(directServer).put(localResolverServer))
                .put("final", ConfigGenerator.DNS_DIRECT_TAG)
                .put("strategy", ipv6Mode.domainStrategy())
        }

        val remoteServer = buildDnsServer(
            tag = ConfigGenerator.DNS_REMOTE_TAG,
            spec = parseDnsServer(remoteDns, mode = "remote"),
            detour = "proxy",
            resolverTag = ConfigGenerator.DNS_DIRECT_TAG
        )

        val servers = JSONArray().apply {
            put(remoteServer)
            put(directServer)
            put(localResolverServer)
        }

        val dns = JSONObject()
            .put("servers", servers)
            .put("final", ConfigGenerator.DNS_REMOTE_TAG)
            .put("strategy", ipv6Mode.domainStrategy())

        val dnsRules = JSONArray()
        serverDomainHint
            ?.lowercase()
            ?.takeIf { it.isNotBlank() }
            ?.let { serverDomain ->
                dnsRules.put(
                    JSONObject()
                        .put("domain", JSONArray().put(serverDomain))
                        .put("action", "route")
                        .put("server", ConfigGenerator.DNS_DIRECT_TAG)
                )
            }
        if (routingMode == RoutingMode.RULE_BASED && enableGeoCnDomainRule) {
            dnsRules.put(
                JSONObject()
                    .put("rule_set", JSONArray().put("geosite-cn"))
                    .put("action", "route")
                    .put("server", ConfigGenerator.DNS_DIRECT_TAG)
            )
        }
        if (dnsRules.length() > 0) {
            dns.put("rules", dnsRules)
        }

        return dns
    }

    fun validateDnsSettings(
        context: Context,
        remoteDns: String,
        directDns: String
    ): String? {
        return runCatching {
            parseDnsServer(remoteDns, mode = "remote")
            parseDnsServer(directDns, mode = "direct")
            null
        }.getOrElse { error ->
            when (error) {
                is LocalizedException -> error.resolveMessage(context)
                else -> error.message?.takeIf { it.isNotBlank() }
                    ?: context.getString(R.string.error_dns_invalid_format_generic)
            }
        }
    }

    internal fun parseDnsServer(dns: String, mode: String = "raw"): DnsServerSpec {
        val result = try {
            RustCoreNative.parseDnsServer(dns, mode)
        } catch (_: IllegalStateException) {
            throw LocalizedException.of(R.string.error_dns_invalid_format_generic)
        }
        return DnsServerSpec(
            type = result.getString("type"),
            server = result.getString("server"),
            serverPort = result.getInt("server_port"),
            path = result.optString("path", "").takeIf { !result.isNull("path") && it.isNotEmpty() }
        )
    }

    private fun buildDnsServer(
        tag: String,
        spec: DnsServerSpec,
        detour: String? = null,
        resolverTag: String? = null
    ): JSONObject {
        return JSONObject()
            .put("type", spec.type)
            .put("tag", tag)
            .put("server", spec.server)
            .put("server_port", spec.serverPort)
            .apply {
                detour?.let { put("detour", it) }
                spec.path?.let { put("path", it) }
                if (!ConfigGenerator.isIpLiteral(spec.server)) {
                    put(
                        "domain_resolver",
                        JSONObject()
                            .put("server", resolverTag ?: ConfigGenerator.DNS_LOCAL_TAG)
                            .put("strategy", "prefer_ipv4")
                    )
                }
            }
    }
}
