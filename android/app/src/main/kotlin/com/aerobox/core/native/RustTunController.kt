package com.aerobox.core.`native`

import android.content.pm.PackageManager
import android.net.Network
import android.net.VpnService
import android.os.ParcelFileDescriptor

/** Creates the Android TUN described by ConfigGenerator. */
class RustTunController(private val service: VpnService) {
    class LockdownConflictException : IllegalStateException(
        "系统已开启“屏蔽未使用 VPN 的所有连接”，当前分应用代理会使 VPN 外的应用无法联网。请关闭分应用代理后重试，以保留此保护。"
    )

    data class Applications(val include: Set<String> = emptySet(), val exclude: Set<String> = emptySet()) {
        init { require(include.isEmpty() || exclude.isEmpty()) { "Choose include or exclude applications" } }
    }

    /** Caller owns the descriptor. RustCoreNative.start duplicates it. */
    fun establish(options: RustTunOptions, applications: Applications, network: Network?): ParcelFileDescriptor {
        check(VpnService.prepare(service) == null) { "VPN permission is required" }
        val builder = service.Builder().setSession("AeroBox").setMtu(options.mtu)
        options.addresses.forEach { builder.addAddress(it.address, it.length) }
        options.routes.forEach { builder.addRoute(it.address, it.length) }
        options.dnsServers.forEach(builder::addDnsServer)
        builder.setMetered(false)
        builder.setUnderlyingNetworks(network?.let { arrayOf(it) } ?: emptyArray())
        // Saved selections can outlive an installed package. Ignore only that
        // condition; permission and platform failures must still abort startup.
        var allowedApplications = 0
        applications.include.forEach { packageName ->
            try {
                builder.addAllowedApplication(packageName)
                allowedApplications++
            } catch (_: PackageManager.NameNotFoundException) {
                // A missing package has no traffic to include.
            }
        }
        check(applications.include.isEmpty() || allowedApplications > 0) {
            "None of the selected VPN applications are installed"
        }
        var disallowedApplications = 0
        applications.exclude.forEach { packageName ->
            try {
                builder.addDisallowedApplication(packageName)
                disallowedApplications++
            } catch (_: PackageManager.NameNotFoundException) {
                // A missing package has no traffic to exclude.
            }
        }
        val descriptor = checkNotNull(builder.establish()) { "Android could not establish TUN" }
        try {
            // Android exposes the running VPN's lockdown state only after
            // establish. Validate before handing the descriptor to the core.
            if ((allowedApplications > 0 || disallowedApplications > 0) && service.isLockdownEnabled) {
                throw LockdownConflictException()
            }
            return descriptor
        } catch (failure: Throwable) {
            // The caller cannot own this descriptor until establish returns.
            runCatching { descriptor.close() }.onFailure(failure::addSuppressed)
            throw failure
        }
    }
}
