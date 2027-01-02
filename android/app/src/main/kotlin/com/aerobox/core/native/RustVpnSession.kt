package com.aerobox.core.`native`

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import java.util.concurrent.TimeUnit
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import kotlin.concurrent.withLock

/**
 * Owns the Rust core, Android TUN and network monitoring for a VPN session.
 * Start, stop and network changes run on IO workers. stop may run concurrently
 * with startOrReloadService to interrupt native startup.
 */
class RustVpnSession(
    service: VpnService,
    connectivity: ConnectivityManager,
    initialNetwork: PhysicalNetwork,
    private val onNetworkRefreshFailure: (Throwable) -> Unit = {
        Log.w("AeroBoxRustVpn", "Physical network refresh failed", it)
    },
) : AutoCloseable {
    val platform = VpnPlatformCallbacks(service, connectivity, initialNetwork)
    private val tunnels = RustTunController(service)
    private val lifecycle = ReentrantLock()
    private val networkLock = ReentrantLock()
    private val networkStateChanged = networkLock.newCondition()
    private val networkRevision = AtomicLong()
    private val stopping = AtomicBoolean(false)
    private val closed = AtomicBoolean(false)
    private var networkWorker: ExecutorService? = null
    private var networkWorkQueued = false
    private var networkWorkId = 0L
    private var networkWorkerEpoch = 0L
    private var lastNetworkEventNanos = 0L
    private val insideNetworkWorker = ThreadLocal<Boolean>()
    private var descriptor: ParcelFileDescriptor? = null
    @Volatile private var network: PhysicalNetwork? = initialNetwork
    @Volatile private var active = false

    private companion object {
        val REFRESH_QUIET_NANOS = TimeUnit.MILLISECONDS.toNanos(250)
        val REFRESH_MAX_DEBOUNCE_NANOS = TimeUnit.MILLISECONDS.toNanos(1000)
    }

    /** A node switch deliberately starts a fresh TUN and resets its traffic totals. */
    fun startOrReloadService(config: String, applications: RustTunController.Applications = RustTunController.Applications()) {
        lifecycle.withLock {
            check(!closed.get()) { "VPN session is closed" }
            stopping.set(false)
            val tunOptions = RustCoreNative.tunOptions(config)
            platform.setNetworkChangeListener(null)
            retireNetworkWorker()
            RustCoreNative.stop()
            platform.stopNetworkMonitoring()
            networkLock.withLock {
                active = false
                networkStateChanged.signalAll()
            }
            descriptor?.close()
            descriptor = null
            check(!stopping.get()) { "VPN start cancelled" }
            val startedOnRevision = networkRevision.get()
            val tun = tunnels.establish(tunOptions, applications, network?.network)
            try {
                check(!stopping.get()) { "VPN start cancelled" }
                platform.setNetworkChangeListener(::candidateNetworksChanged)
                platform.startNetworkMonitoring()
                RustCoreNative.start(config, tun.fd, platform)
                check(!stopping.get()) { "VPN start cancelled" }
                descriptor = tun
                val changedDuringStart = networkLock.withLock {
                    platform.applyUnderlyingNetwork()
                    active = true
                    networkRevision.get() != startedOnRevision
                }
                if (changedDuringStart) RustCoreNative.networkChanged()
            } catch (failure: Throwable) {
                active = false
                descriptor = null
                platform.setNetworkChangeListener(null)
                retireNetworkWorker()
                runCatching { RustCoreNative.stop() }.onFailure(failure::addSuppressed)
                runCatching { platform.stopNetworkMonitoring() }.onFailure(failure::addSuppressed)
                runCatching { tun.close() }.onFailure(failure::addSuppressed)
                throw failure
            }
        }
    }

    /** Publish the host's default first, then enqueue a serialized native refresh.
     * Native refresh failures are delivered to onNetworkRefreshFailure.
     */
    fun networkChanged(replacement: PhysicalNetwork?) {
        networkLock.withLock {
            if (closed.get()) return
            network = replacement
            platform.publishNetwork(replacement)
            lastNetworkEventNanos = System.nanoTime()
            networkRevision.incrementAndGet()
            networkStateChanged.signalAll()
            enqueueNetworkRefreshLocked()
        }
    }

    private fun candidateNetworksChanged() {
        networkLock.withLock {
            if (closed.get()) return
            lastNetworkEventNanos = System.nanoTime()
            networkRevision.incrementAndGet()
            networkStateChanged.signalAll()
            enqueueNetworkRefreshLocked()
        }
    }

    // Coalesce back-to-back DefaultNetworkMonitor / PhysicalNetworkRegistry /
    // DHCPv6 bursts into one native refresh without delaying total loss (network == null).
    private fun awaitNetworkDebounceLocked(epoch: Long): Boolean {
        val deadline = System.nanoTime() + REFRESH_MAX_DEBOUNCE_NANOS
        while (true) {
            if (epoch != networkWorkerEpoch || !active || stopping.get() || closed.get()) {
                return false
            }
            if (network == null) return true
            val now = System.nanoTime()
            val quietRemaining = (lastNetworkEventNanos + REFRESH_QUIET_NANOS) - now
            val maxRemaining = deadline - now
            val waitNanos = minOf(quietRemaining, maxRemaining)
            if (waitNanos <= 0L) return true
            try {
                networkStateChanged.awaitNanos(waitNanos)
            } catch (_: InterruptedException) {
                return false
            }
        }
    }

    // Call under networkLock. Initial callbacks during startup only advance the
    // revision; startOrReloadService refreshes once native startup has completed.
    private fun enqueueNetworkRefreshLocked() {
        if (!active || stopping.get() || closed.get() || networkWorkQueued) return
        val worker = networkWorker ?: Executors.newSingleThreadExecutor { task ->
            Thread(task, "aerobox-network-refresh").apply { isDaemon = true }
        }.also { networkWorker = it }
        val epoch = networkWorkerEpoch
        val workId = ++networkWorkId
        networkWorkQueued = true
        worker.execute {
            insideNetworkWorker.set(true)
            var attemptedRevision: Long? = null
            try {
                while (true) {
                    val ready = networkLock.withLock { awaitNetworkDebounceLocked(epoch) }
                    if (!ready) return@execute
                    var finished = false
                    lifecycle.withLock {
                        val revision = networkLock.withLock {
                            if (epoch != networkWorkerEpoch || !active || stopping.get() || closed.get()) {
                                null
                            } else {
                                networkRevision.get()
                            }
                        } ?: return@execute
                        attemptedRevision = revision
                        platform.applyUnderlyingNetwork()
                        RustCoreNative.networkChanged()
                        finished = networkLock.withLock {
                            if (epoch != networkWorkerEpoch || !active || stopping.get() || closed.get()) {
                                true
                            } else if (revision != networkRevision.get()) {
                                false
                            } else {
                                networkWorkQueued = false
                                true
                            }
                        }
                    }
                    if (finished) return@execute
                }
            } catch (failure: Throwable) {
                if (!stopping.get() && !closed.get()) {
                    runCatching { onNetworkRefreshFailure(failure) }.onFailure {
                        Log.w("AeroBoxRustVpn", "Network refresh failure callback failed", it)
                    }
                }
            } finally {
                networkLock.withLock {
                    if (epoch == networkWorkerEpoch && workId == networkWorkId) {
                        networkWorkQueued = false
                        if (attemptedRevision != networkRevision.get()) enqueueNetworkRefreshLocked()
                    }
                }
                insideNetworkWorker.remove()
            }
        }
    }

    private fun retireNetworkWorker(): ExecutorService? = networkLock.withLock {
        networkWorkerEpoch++
        networkWorkQueued = false
        networkStateChanged.signalAll()
        networkWorker.also {
            networkWorker = null
            // An error callback may close the session on this worker. Do not
            // interrupt that thread while it is performing native cleanup.
            if (insideNetworkWorker.get() == true) it?.shutdown() else it?.shutdownNow()
        }
    }

    fun closeService() {
        stopping.set(true)
        platform.setNetworkChangeListener(null)
        val retiredWorker = retireNetworkWorker()
        var finalWorker: ExecutorService? = null
        // Do not acquire lifecycle first: start may be inside a blocking JNI call.
        // Retry while startup owns the lock: stop can race just before JNI has
        // registered the new startup token. The next retry cancels that token.
        while (true) {
            RustCoreNative.stop()
            if (lifecycle.tryLock(50, TimeUnit.MILLISECONDS)) break
        }
        try {
            active = false
            // Startup may have entered after the first cancellation request.
            // Once lifecycle is held, remove anything that it registered.
            platform.setNetworkChangeListener(null)
            finalWorker = retireNetworkWorker()
            try {
                // A start can finish between the last stop and acquiring this
                // lock. Closing our descriptor alone leaves native's TUN copy.
                RustCoreNative.stop()
            }
            finally {
                try { descriptor?.close() }
                finally {
                    descriptor = null
                    platform.stopNetworkMonitoring()
                }
            }
        } finally {
            lifecycle.unlock()
            // A worker may have been waiting for lifecycle; only join after
            // unlocking so it can observe the retired epoch and exit.
            if (insideNetworkWorker.get() != true) {
                retiredWorker?.awaitTermination(5, TimeUnit.SECONDS)
                finalWorker?.awaitTermination(5, TimeUnit.SECONDS)
            }
        }
    }
    override fun close() {
        closed.set(true)
        try { closeService() }
        finally { platform.close() }
    }
    /** A stopped or replaced native session has no counters to publish. */
    fun trafficCounters(): TrafficCounters? = if (active) RustCoreNative.trafficCounters() else null

    fun connectionSnapshot(): List<TrackedConnection> = RustCoreNative.connections()

    fun closeTrackedConnection(id: String) = RustCoreNative.closeConnection(id)
    fun closeAllTrackedConnections() = RustCoreNative.closeAllConnections()

    fun drainLogs(accept: (String) -> Unit) {
        RustCoreNative.drainLogs().forEach(accept)
    }
}
