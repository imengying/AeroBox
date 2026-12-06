package com.aerobox.core.logging

import android.content.Context
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import androidx.core.app.NotificationManagerCompat
import com.aerobox.BuildConfig
import com.aerobox.data.model.VpnState
import com.aerobox.utils.PreferenceManager.VpnConfigPreferences
import org.json.JSONArray
import org.json.JSONObject

/** Captures the diagnostic fields independently of a screen or document destination. */
object DiagnosticReport {
    fun capture(context: Context, state: VpnState, settings: VpnConfigPreferences, coreVersion: String): String {
        val logs = (CrashDiagnostics.entries.value + RuntimeLogBuffer.lines.value).sortedBy { it.timestamp }
        return JSONObject()
            .put("appVersion", BuildConfig.VERSION_NAME)
            .put("coreVersion", coreVersion)
            .put("androidApi", Build.VERSION.SDK_INT)
            .put("androidRelease", Build.VERSION.RELEASE)
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("systemBuild", Build.DISPLAY)
            .put("securityPatch", Build.VERSION.SECURITY_PATCH)
            .put("abis", JSONArray(Build.SUPPORTED_ABIS.toList()))
            .put("connected", state.isConnected)
            .put("serviceActive", state.serviceActive)
            .put("vpnPermissionGranted", VpnService.prepare(context) == null)
            .put("batteryOptimizationExempt", context.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(context.packageName) ?: false)
            .put("notificationsEnabled", NotificationManagerCompat.from(context).areNotificationsEnabled())
            .put("protocol", state.currentNode?.type?.name ?: "")
            .put("routingMode", settings.routingMode.name)
            .put("ipv6Mode", settings.ipv6Mode.name)
            .put("logLevel", "error")
            .put("logs", JSONArray().apply {
                logs.forEach { put(JSONObject().put("time", it.timestamp).put("message", it.message)) }
            }).toString(2)
    }
}
