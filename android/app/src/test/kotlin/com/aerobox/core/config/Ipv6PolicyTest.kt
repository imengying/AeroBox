package com.aerobox.core.config

import com.aerobox.data.model.IPv6Mode
import com.aerobox.data.model.CustomRuleSet
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.RoutingMode
import com.aerobox.data.model.RuleSetAction
import com.aerobox.data.model.RuleSetFormat
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class Ipv6PolicyTest {
    private fun node(server: String) = ProxyNode(name = "test", type = ProxyType.SOCKS, server = server, port = 1080)

    @Test fun nodeAddressFamilyDoesNotChangeWebsiteDns() {
        for (mode in IPv6Mode.entries) {
            val configs = listOf("192.0.2.1", "2001:db8::1").map {
                JSONObject(ConfigGenerator.generateVpnConfig(node(it), RoutingMode.GLOBAL_PROXY, ipv6Mode = mode))
            }
            assertEquals(configs[0].getJSONObject("dns").toString(), configs[1].getJSONObject("dns").toString())
            assertEquals(configs[0].getJSONObject("route").toString(), configs[1].getJSONObject("route").toString())
            for (config in configs) {
                assertEquals(mode.domainStrategy(), config.getJSONObject("dns").getString("strategy"))
            }
        }
    }

    @Test fun ipv4WebsitesStillAllowIpv6DnsAndIpv6OnlyNodeEntrances() {
        val raw = ConfigGenerator.generateVpnConfig(node("proxy.example"), RoutingMode.GLOBAL_PROXY,
            directDns = "udp://[2001:db8::53]:5353", remoteDns = "tcp://[2001:db8::54]:5354", ipv6Mode = IPv6Mode.DISABLE)
        val config = JSONObject(raw)
        val dns = config.getJSONObject("dns")
        assertEquals("ipv4_only", dns.getString("strategy"))
        assertEquals("2001:db8::54", dns.getJSONArray("servers").getJSONObject(0).getString("server"))
        assertEquals("2001:db8::53", dns.getJSONArray("servers").getJSONObject(1).getString("server"))
        val resolver = config.getJSONArray("outbounds").getJSONObject(0).getJSONObject("domain_resolver")
        assertEquals("prefer_ipv4", resolver.getString("strategy")) // Includes AAAA when no A exists.
        assertEquals(1, config.getJSONArray("inbounds").getJSONObject(0).getJSONArray("address").length())
        val test = JSONObject(ConfigGenerator.generateUrlTestConfig(node("proxy.example"), ipv6Mode = IPv6Mode.DISABLE))
        assertEquals(resolver.toString(), test.getJSONArray("outbounds").getJSONObject(0).getJSONObject("domain_resolver").toString())
        val domainDns = JSONObject(ConfigGenerator.generateVpnConfig(node("proxy.example"), RoutingMode.GLOBAL_PROXY,
            remoteDns = "https://dns.example/dns-query", ipv6Mode = IPv6Mode.DISABLE))
        assertEquals("prefer_ipv4", domainDns.getJSONObject("dns").getJSONArray("servers")
            .getJSONObject(0).getJSONObject("domain_resolver").getString("strategy"))
    }

    @Test fun vpnUsesOnlyTunAndRealDnsWhileRemoteRuleCachingStillWorks() {
        val rule = CustomRuleSet(1, "custom", "https://rules.example/test.json",
            RuleSetFormat.SOURCE, RuleSetAction.DIRECT, enabled = true)
        for (routing in RoutingMode.entries) {
            for (ipv6 in IPv6Mode.entries) {
                val config = JSONObject(ConfigGenerator.generateVpnConfig(node("proxy.example"), routing,
                    ipv6Mode = ipv6, customRuleSets = listOf(rule)))
                val inbounds = config.getJSONArray("inbounds")
                assertEquals(1, inbounds.length())
                val tun = inbounds.getJSONObject(0)
                assertEquals("tun", tun.getString("type"))
                assertFalse(tun.has("listen"))
                assertFalse(tun.has("listen_port"))
                assertEquals(if (ipv6.enablesIpv6Tun()) 2 else 1, tun.getJSONArray("address").length())
                val dns = config.getJSONObject("dns")
                val servers = dns.getJSONArray("servers")
                assertFalse((0 until servers.length()).any { servers.getJSONObject(it).getString("type") == "fakeip" })
                assertEquals(ipv6.domainStrategy(), dns.getString("strategy"))
                if (routing != RoutingMode.DIRECT) {
                    val rules = dns.getJSONArray("rules")
                    assertEquals(1, rules.length())
                    assertEquals("proxy.example", rules.getJSONObject(0).getJSONArray("domain").getString(0))
                    assertEquals("dns-direct", rules.getJSONObject(0).getString("server"))
                } else {
                    assertFalse(dns.has("rules"))
                }
                val cache = config.getJSONObject("experimental").optJSONObject("cache_file")
                if (routing == RoutingMode.RULE_BASED) {
                    assertNotNull(cache)
                    assertTrue(cache!!.getBoolean("enabled"))
                    assertFalse(cache.has("store_fakeip"))
                } else {
                    assertNull(cache)
                }
            }
        }
    }
}
