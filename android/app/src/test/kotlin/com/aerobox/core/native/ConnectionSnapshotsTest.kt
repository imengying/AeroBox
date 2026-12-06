package com.aerobox.core.`native`

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Test

class ConnectionSnapshotsTest {
    @Test fun snapshotDecodesOnceIntoImmutableRowsWithoutLosingLongCounters() {
        val source = JSONArray("""[{"id":"flow-0","network":"tcp",
            "source":"[fd00::1]:12345","destination":"[2001:db8::1]:443",
            "domain":"example.test","process":"com.example.browser","outbound":"proxy",
            "rule":"destination_port=443","upload":9007199254740993,"download":9223372036854775807}]""")
        val rows = parseTrackedConnections(source)
        assertEquals(listOf(TrackedConnection(
            id = "flow-0", network = "tcp", source = "[fd00::1]:12345",
            destination = "[2001:db8::1]:443", domain = "example.test",
            process = "com.example.browser", outbound = "proxy", rule = "destination_port=443",
            upload = 9_007_199_254_740_993L, download = Long.MAX_VALUE,
        )), rows)
        source.getJSONObject(0).put("id", "changed after parsing")
        assertEquals("flow-0", rows.single().id)
        assertEquals(emptyList<TrackedConnection>(), parseTrackedConnections(JSONArray()))
    }
}
