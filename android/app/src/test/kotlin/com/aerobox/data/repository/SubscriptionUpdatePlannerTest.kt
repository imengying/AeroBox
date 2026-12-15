package com.aerobox.data.repository

import com.aerobox.data.model.NodeLatencyState
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.ProxyType
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

class SubscriptionUpdatePlannerTest {
    private val first = ProxyNode(id = 1L, name = "A", type = ProxyType.SHADOWSOCKS,
        server = "192.0.2.1", port = 443, password = "old", method = "aes-128-gcm",
        subscriptionId = 8L, latency = 30, createdAt = 100L)

    @Test fun unchangedRefreshReusesTheStoredNodesAndKeepsLatency() {
        val existing = listOf(first, first.copy(id = 2L, name = "B", createdAt = 110L))
        val fresh = existing.map { it.copy(id = 0L, subscriptionId = 0L, createdAt = 999L, latency = -1) }
        val plan = SubscriptionUpdatePlanner.plan(existing, fresh, 8L, 999L)
        assertSame(existing, plan.nodes)
        assertTrue(plan.changed.isEmpty())
        assertEquals(0, plan.summary.changedCount)
    }

    @Test fun collidingTimestampsAreStillRepairedOnAnOtherwiseUnchangedRefresh() {
        val existing = listOf(first, first.copy(id = 2L, name = "B"))
        val plan = SubscriptionUpdatePlanner.plan(existing, existing.map { it.copy(id = 0L) }, 8L, 999L)
        assertEquals(101L, plan.changed.single().createdAt)
        assertEquals(0, plan.summary.changedCount)
    }

    @Test fun duplicateNamesMatchExactConnectionsBeforeFallingBackToEndpoint() {
        val second = first.copy(id = 2L, password = "different", latency = 90, createdAt = 101L)
        val fresh = listOf(second.copy(id = 0), first.copy(id = 0, password = "updated"))
        val plan = SubscriptionUpdatePlanner.plan(listOf(first, second), fresh, 8L, 999L)
        assertEquals(listOf(2L, 1L), plan.nodes.map { it.id })
        assertEquals(listOf(90, NodeLatencyState.UNTESTED), plan.nodes.map { it.latency })
        assertEquals(1, plan.summary.updatedCount)
    }

    @Test fun renamePreservesIdentityAndLatencyButCountsAsAnUpdate() {
        val plan = SubscriptionUpdatePlanner.plan(listOf(first), listOf(first.copy(id = 0, name = "renamed")), 8L, 999L)
        assertEquals(1L, plan.nodes.single().id)
        assertEquals(30, plan.nodes.single().latency)
        assertEquals(SubscriptionUpdateSummary(updatedCount = 1), plan.summary)
        assertTrue(plan.added.isEmpty())
    }

    @Test fun changedCredentialsInvalidateLatencyAndKeepStableId() {
        val plan = SubscriptionUpdatePlanner.plan(listOf(first), listOf(first.copy(id = 0, password = "new")), 8L, 999L)
        assertEquals(1L, plan.nodes.single().id)
        assertEquals(NodeLatencyState.UNTESTED, plan.nodes.single().latency)
        assertEquals(1, plan.changed.size)
    }

    @Test fun newProtocolSettingsInvalidateLatencyAndKeepStableId() {
        val anytls = first.copy(type = ProxyType.ANYTLS)
        val http = first.copy(type = ProxyType.HTTP, tls = true)
        val hysteria = first.copy(type = ProxyType.HYSTERIA2, serverPorts = "443,8443")
        val cases = listOf(
            anytls to anytls.copy(anytlsClientMetadata = "client"), anytls to anytls.copy(anytlsDisableReuse = true),
            http to http.copy(httpVersion = 2), http to http.copy(httpDisableVersionFallback = true),
            http to http.copy(httpIdleTimeout = "1s"), http to http.copy(httpPingTimeout = "1s"),
            http to http.copy(tlsHandshakeTimeout = "1s"),
            http to http.copy(tlsCertificateChainSha256 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
            hysteria to hysteria.copy(hysteria2DisableLossCompensation = true), hysteria to hysteria.copy(hopIntervalMax = "30s"),
            hysteria to hysteria.copy(obfsMinPacketSize = 0), hysteria to hysteria.copy(obfsMaxPacketSize = 1200),
            http to http.copy(tlsKernelTx = true), http to http.copy(tlsKernelRx = true),
            first.copy(type = ProxyType.VLESS) to first.copy(type = ProxyType.VLESS, vlessEncryption = "none")
        )
        for ((original, fresh) in cases) {
            val plan = SubscriptionUpdatePlanner.plan(listOf(original), listOf(fresh.copy(id = 0)), 8L, 999L)
            assertEquals(1L, plan.nodes.single().id)
            assertEquals(NodeLatencyState.UNTESTED, plan.nodes.single().latency)
            assertEquals(SubscriptionUpdateSummary(updatedCount = 1), plan.summary)
        }
    }

    @Test fun reorderAndDuplicateEndpointsDoNotReuseAnId() {
        val second = first.copy(id = 2, name = "B", createdAt = 101)
        val plan = SubscriptionUpdatePlanner.plan(listOf(first, second),
            listOf(second.copy(id = 0), first.copy(id = 0)), 8L, 999L)
        assertEquals(listOf(2L, 1L), plan.nodes.map { it.id })
        assertEquals(listOf(100L, 101L), plan.nodes.map { it.createdAt })
        assertEquals(0, plan.summary.changedCount)
        assertEquals(2, plan.changed.size) // Persist order changes, without presenting them as connection changes.
    }

    @Test fun additionsAndDeletionsAreComputedAgainstTheCommitSnapshot() {
        val fresh = first.copy(id = 0, name = "different", server = "192.0.2.2")
        val plan = SubscriptionUpdatePlanner.plan(listOf(first), listOf(fresh), 8L, 999L)
        assertEquals(listOf(first), plan.removed)
        assertEquals(0L, plan.added.single().id)
        assertEquals(8L, plan.added.single().subscriptionId)
        assertEquals(SubscriptionUpdateSummary(addedCount = 1, deletedCount = 1), plan.summary)
    }

    @Test fun onlyRemovedSelectionsWithNewNodesNeedAnotherDatabaseRead() = runTest {
        val added = first.copy(id = 0, name = "new", server = "192.0.2.2")
        val retained = first.copy(id = 2L, name = "existing", server = "192.0.2.3")
        val plan = SubscriptionUpdatePlanner.plan(listOf(first, retained), listOf(added, retained), 8L, 999L)
        assertNull(plan.replacementFor(retained.id) { error("retained selection") })
        assertNull(plan.replacementFor(77L) { error("another subscription") })
        assertEquals(99L, plan.replacementFor(first.id) { listOf(added.copy(id = 99L), retained) })

        val deleted = SubscriptionUpdatePlanner.plan(listOf(first, retained), listOf(retained), 8L, 999L)
        assertEquals(retained.id, deleted.replacementFor(first.id) { error("no generated IDs") })
    }
}
