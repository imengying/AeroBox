package com.aerobox.core.config

import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import com.aerobox.data.model.connectionFingerprint
import org.junit.Assert.*
import org.junit.Test

class AnyTlsConfigTest {
    private val node = ProxyNode(
        name = "AnyTLS", type = ProxyType.ANYTLS, server = "proxy.test", port = 443,
        password = "fixture", tls = true
    )

    @Test fun poolOptionsPreserveDefaultsAndExplicitZero() {
        val defaults = OutboundConfigBuilder.buildProxyOutbound(node)
        assertFalse(defaults.has("idle_session_check_interval"))
        assertFalse(defaults.has("idle_session_timeout"))
        assertFalse(defaults.has("min_idle_session"))
        val custom = node.copy(anytlsIdleSessionCheckInterval = "15s",
            anytlsIdleSessionTimeout = "2m", anytlsMinIdleSession = 0)
        val outbound = OutboundConfigBuilder.buildProxyOutbound(custom)
        assertEquals("15s", outbound.getString("idle_session_check_interval"))
        assertEquals("2m", outbound.getString("idle_session_timeout"))
        assertEquals(0, outbound.getInt("min_idle_session"))
        assertNotEquals(node.connectionFingerprint(), custom.connectionFingerprint())
    }
}
