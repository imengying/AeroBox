package com.aerobox.core.`native`

import org.json.JSONArray

/** The App's connection snapshot; routing and endpoint selection happen in Rust. */
data class TrackedConnection(
    val id: String,
    val network: String,
    val source: String,
    val destination: String,
    val domain: String,
    val process: String,
    val outbound: String,
    val rule: String,
    val upload: Long,
    val download: Long,
)

internal fun parseTrackedConnections(rows: JSONArray): List<TrackedConnection> =
    List(rows.length()) { index ->
        val row = rows.getJSONObject(index)
        TrackedConnection(
            id = row.getString("id"),
            network = row.getString("network"),
            source = row.getString("source"),
            destination = row.getString("destination"),
            domain = row.getString("domain"),
            process = row.getString("process"),
            outbound = row.getString("outbound"),
            rule = row.getString("rule"),
            upload = row.getLong("upload"),
            download = row.getLong("download"),
        )
    }
