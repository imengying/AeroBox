package com.aerobox.core.`native`

import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet6Address
import java.net.InetAddress

/** Validated by Rust; Kotlin only passes these values to VpnService.Builder. */
data class RustTunOptions(
    val mtu: Int,
    val addresses: List<Prefix>,
    val routes: List<Prefix>,
    val dnsServers: List<InetAddress>,
) {
    data class Prefix(val address: InetAddress, val length: Int)

    companion object {
        fun fromJson(value: JSONObject) = RustTunOptions(
            mtu = value.getInt("mtu"),
            addresses = prefixes(value.getJSONArray("addresses")),
            routes = prefixes(value.getJSONArray("routes")),
            dnsServers = value.getJSONArray("dnsServers").let { values ->
                List(values.length()) { ip(values.getJSONArray(it)) }
            },
        )

        private fun prefixes(values: JSONArray) = List(values.length()) { index ->
            val prefix = values.getJSONObject(index)
            Prefix(ip(prefix.getJSONArray("bytes")), prefix.getInt("length"))
        }

        // Raw bytes never invoke a hostname lookup on an Android worker.
        private fun ip(bytes: JSONArray): InetAddress {
            val raw = ByteArray(bytes.length()) { bytes.getInt(it).toByte() }
            // InetAddress collapses IPv4-mapped IPv6 to four bytes, losing the
            // address family and invalidating the prefix supplied by Rust.
            return if (raw.size == 16) Inet6Address.getByAddress(null, raw, -1)
            else InetAddress.getByAddress(raw)
        }
    }
}
