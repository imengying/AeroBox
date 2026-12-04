package com.aerobox.core.config

import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MultiplexConfigTest {
    @Test fun udpOverTcpSettingDoesNotDiscardMultiplex() {
        val node = ProxyNode(name = "SS", type = ProxyType.SHADOWSOCKS,
            server = "proxy.test", port = 443, password = "fixture", method = "aes-128-gcm",
            muxEnabled = true, muxProtocol = "yamux", udpOverTcpVersion = 1)
        for (enabled in listOf(false, true, null)) {
            val outbound = OutboundConfigBuilder.buildProxyOutbound(node.copy(udpOverTcpEnabled = enabled))
            assertTrue(outbound.getJSONObject("multiplex").getBoolean("enabled"))
            assertEquals("yamux", outbound.getJSONObject("multiplex").getString("protocol"))
            if (enabled == false) {
                assertEquals(false, outbound.get("udp_over_tcp"))
            } else {
                assertEquals(1, outbound.getJSONObject("udp_over_tcp").getInt("version"))
                assertTrue(outbound.getJSONObject("udp_over_tcp").getBoolean("enabled"))
            }
        }
    }
}
