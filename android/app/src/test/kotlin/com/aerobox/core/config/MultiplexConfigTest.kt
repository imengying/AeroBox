package com.aerobox.core.config

import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.core.subscription.JsonNodeParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test fun explicitMultiplexOptionsReachNativeValidationWithoutInventedDefaults() {
        val node = JsonNodeParser.parseJsonContent("""{
            "type":"vless", "server":"proxy.test", "server_port":443, "uuid":"fixture",
            "multiplex":{"enabled":true, "protocol":"unknown", "max_connections":-1,
                "min_streams":0, "max_streams":0, "brutal":{"enabled":true,"up_mbps":10}}
        }""").nodes.single()
        val mux = OutboundConfigBuilder.buildProxyOutbound(node).getJSONObject("multiplex")
        assertEquals("unknown", mux.getString("protocol"))
        assertEquals(-1, mux.getInt("max_connections"))
        assertEquals(0, mux.getInt("min_streams"))
        assertEquals(0, mux.getInt("max_streams"))
        assertEquals(10, mux.getJSONObject("brutal").getInt("up_mbps"))
        assertFalse(mux.getJSONObject("brutal").has("down_mbps"))
        val invalidRate = OutboundConfigBuilder.buildProxyOutbound(node.copy(muxBrutalUpMbps = -1))
            .getJSONObject("multiplex").getJSONObject("brutal")
        assertEquals(-1, invalidRate.getInt("up_mbps"))
        val disabled = OutboundConfigBuilder.buildProxyOutbound(node.copy(muxBrutalEnabled = false))
            .getJSONObject("multiplex").getJSONObject("brutal")
        assertFalse(disabled.getBoolean("enabled"))
        assertFalse(disabled.has("up_mbps"))
    }
}
