package com.aerobox.core.`native`

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.Inet6Address

class RustTunOptionsTest {
    @Test fun mappedIpv6RetainsItsFamilyAndPrefixAcrossTheNativeBoundary() {
        val options = RustTunOptions.fromJson(JSONObject("""{
            "mtu":9000,
            "addresses":[{"bytes":[0,0,0,0,0,0,0,0,0,0,255,255,192,0,2,1],"length":120}],
            "routes":[{"bytes":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"length":0}],
            "dnsServers":[[0,0,0,0,0,0,0,0,0,0,255,255,192,0,2,2]]
        }"""))
        assertTrue(options.addresses.single().address is Inet6Address)
        assertEquals(120, options.addresses.single().length)
        assertTrue(options.routes.single().address is Inet6Address)
        assertTrue(options.dnsServers.single() is Inet6Address)
    }
}
