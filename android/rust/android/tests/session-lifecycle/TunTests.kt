package com.aerobox.core.`native`

import android.net.VpnService
import org.json.TUN_CONFIG
import java.io.IOException

private val perAppSelections = listOf(
    RustTunController.Applications(include = setOf("app.one")),
    RustTunController.Applications(exclude = setOf("app.one")),
)

internal fun lockdownRejectsPerAppBeforeNativeStart() {
    for (applications in perAppSelections) {
        RustCoreNative.reset()
        val service = VpnService().apply { lockdownEnabled = true }
        var nativeStarts = 0
        RustCoreNative.onStart = { nativeStarts++ }
        session(service).use { vpn ->
            val failure = runCatching { vpn.startOrReloadService(TUN_CONFIG, applications) }.exceptionOrNull()
            check(failure is RustTunController.LockdownConflictException)
            check(failure.message.orEmpty().contains("屏蔽未使用 VPN 的所有连接"))
            check(failure.message.orEmpty().contains("关闭分应用代理"))
            check(service.lockdownReads == 1)
            check(service.establishedTunnels.single().closed)
            check(service.establishedTunnels.single().closeCalls == 1)
            check(nativeStarts == 0 && !RustCoreNative.running)
            check(service.lockdownEnabled)
            check(service.lastBuilder?.allowedApplications == applications.include)
            check(service.lastBuilder?.disallowedApplications == applications.exclude)
        }
    }
}

internal fun perAppWithoutLockdownStartsNormally() {
    for (applications in perAppSelections) {
        RustCoreNative.reset()
        val service = VpnService()
        session(service).use { vpn ->
            vpn.startOrReloadService(TUN_CONFIG, applications)
            check(RustCoreNative.running)
            check(service.lockdownReads == 1)
            check(!service.establishedTunnels.single().closed)
            check(service.lastBuilder?.allowedApplications == applications.include)
            check(service.lastBuilder?.disallowedApplications == applications.exclude)
            val builder = checkNotNull(service.lastBuilder)
            check(builder.configuredMtu == 9000)
            check(builder.addresses.single() == (java.net.InetAddress.getByAddress(byteArrayOf(10, 7, 0, 1)) to 30))
            check(builder.routes.single() == (java.net.InetAddress.getByAddress(byteArrayOf(0, 0, 0, 0)) to 0))
            check(builder.dnsServers.single() == java.net.InetAddress.getByAddress(byteArrayOf(10, 7, 0, 2)))
        }
        check(service.establishedTunnels.single().closed)
    }
}

internal fun invalidTunOptionsLeaveCurrentConnectionRunning() {
    RustCoreNative.reset()
    val service = VpnService()
    session(service).use { vpn ->
        vpn.startOrReloadService(TUN_CONFIG)
        val descriptor = service.establishedTunnels.single()
        check(runCatching { vpn.startOrReloadService("invalid") }.isFailure)
        check(RustCoreNative.running && !descriptor.closed)
        check(service.establishedTunnels.size == 1)
    }
}

internal fun lockdownAllowsAllAppsAndIgnoresUninstalledExclusions() {
    for (applications in listOf(
        RustTunController.Applications(),
        RustTunController.Applications(exclude = setOf("app.uninstalled")),
    )) {
        RustCoreNative.reset()
        val service = VpnService().apply { lockdownEnabled = true }
        session(service).use { vpn ->
            vpn.startOrReloadService(TUN_CONFIG, applications)
            check(RustCoreNative.running && service.lockdownEnabled)
            check(!service.establishedTunnels.single().closed)
            check(service.lastBuilder?.allowedApplications?.isEmpty() == true)
            check(service.lastBuilder?.disallowedApplications?.isEmpty() == true)
        }
        check(service.establishedTunnels.single().closed)
    }
}

internal fun uninstalledIncludeDoesNotFallBackToAllApps() {
    RustCoreNative.reset()
    val service = VpnService().apply { lockdownEnabled = true }
    session(service).use { vpn ->
        val failure = runCatching {
            vpn.startOrReloadService(TUN_CONFIG, RustTunController.Applications(include = setOf("app.uninstalled")))
        }.exceptionOrNull()
        check(failure?.message == "None of the selected VPN applications are installed")
        check(service.establishedTunnels.isEmpty() && !RustCoreNative.running)
    }
}

internal fun lockdownConflictPreservesDescriptorCloseFailure() {
    RustCoreNative.reset()
    val cleanupFailure = IOException("TUN close failed")
    val service = VpnService().apply {
        lockdownEnabled = true
        tunCloseFailure = cleanupFailure
    }
    session(service).use { vpn ->
        val failure = runCatching { vpn.startOrReloadService(TUN_CONFIG, perAppSelections.first()) }.exceptionOrNull()
        check(failure is RustTunController.LockdownConflictException)
        check(failure.suppressed.single() === cleanupFailure)
        check(service.establishedTunnels.single().closeCalls == 1)
        check(!RustCoreNative.running)
    }
}

internal fun lockdownQueryFailureClosesDescriptorAndPreservesCause() {
    RustCoreNative.reset()
    val queryFailure = SecurityException("VPN state query failed")
    val cleanupFailure = IOException("TUN close failed")
    val service = VpnService().apply {
        lockdownReadFailure = queryFailure
        tunCloseFailure = cleanupFailure
    }
    session(service).use { vpn ->
        val failure = runCatching { vpn.startOrReloadService(TUN_CONFIG, perAppSelections.last()) }.exceptionOrNull()
        check(failure === queryFailure)
        check(failure.suppressed.single() === cleanupFailure)
        check(service.establishedTunnels.single().closeCalls == 1)
        check(!RustCoreNative.running)
    }
}
