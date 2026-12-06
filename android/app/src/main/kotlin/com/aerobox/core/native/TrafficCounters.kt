package com.aerobox.core.`native`

/** One native snapshot of the current VPN session's cumulative byte counters. */
data class TrafficCounters(val upload: Long, val download: Long)
