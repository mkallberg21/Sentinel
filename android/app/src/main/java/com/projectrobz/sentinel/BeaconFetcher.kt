package com.projectrobz.sentinel

import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import org.json.JSONObject

/**
 * Fetches each enrolled institution's contact beacon (S5), only when something happens.
 *
 * A beacon is a short-lived signed filter: it goes stale after 3 minutes (beacon.rs
 * MAX_AGE_MINUTES). Earlier builds fetched every minute while the process was alive, which
 * woke the CPU and radio with nothing to check (docs/energy/BASELINE.md). Now a fetch
 * happens only when a fresh beacon is needed: a call or text arrives ([fresh], within a
 * deadline so the call screening answer stays inside Android's 5 seconds), the app is
 * opened, an institution is enrolled, or the customer asks Verify Caller. Nothing runs
 * while nothing happens.
 *
 * The design fetches through the oblivious relay so the institution never learns which
 * customer checked. Without a configured service this development build fetches directly,
 * which exposes the phone's IP address to the institution: do not ship that to customers
 * (docs/ANDROID.md).
 */
object BeaconFetcher {
    /** A beacon fetched this recently (milliseconds) is fresh enough to skip a fetch. */
    const val FRESH_MS = 120_000L
    private val pool = Executors.newSingleThreadExecutor()
    @Volatile var lastResult: String = "not fetched yet"
        private set
    /** Fetch rounds since the process started (energy measurement, docs/energy/). */
    @Volatile var rounds: Long = 0
        private set
    @Volatile private var lastOkAt = Long.MIN_VALUE / 2

    private fun now() = android.os.SystemClock.elapsedRealtime()

    /**
     * Make sure beacons are fresh: fetch only if needed, and give up at [deadlineMs] so the
     * caller can still answer in time (the engine then treats the beacon as unavailable,
     * neither confirming nor denying). Call off the main thread.
     */
    fun fresh(app: SentinelApp, deadlineMs: Long = 2_500) {
        if (app.enrolled.isEmpty()) return
        if (now() - lastOkAt < FRESH_MS) return
        fetchAll(app, deadlineMs)
    }

    /** [fresh] on a background thread (app opened, institution enrolled). */
    fun freshAsync(app: SentinelApp) {
        if (app.enrolled.isEmpty()) return
        pool.execute { runCatching { fresh(app, 10_000) } }
    }

    /** Fetch now (Verify Caller, and [fresh]). Call off the main thread. */
    @Synchronized
    fun fetchAll(app: SentinelApp, deadlineMs: Long = 10_000) {
        rounds++
        val end = now() + deadlineMs
        val urls = JSONObject(app.engine.beaconUrls())
        var ok = 0
        var failed = 0
        for (id in urls.keys()) {
            if (id !in app.enrolled) continue
            val left = (end - now()).toInt()
            if (left < 200) {
                failed++
                continue
            }
            try {
                // through the service (and the oblivious relay when set), so the institution
                // never learns which phone downloaded its beacon; directly only when no
                // service is configured
                val body = if (ShopCheck.relay(app).isNotEmpty() || ShopCheck.oblivious(app).isNotEmpty()) {
                    ShopCheck.call(app, "GET", "/v1/beacon/$id", null, timeoutMs = left)?.takeIf { it.first == 200 }?.second
                        ?: throw java.io.IOException("service")
                } else {
                    val c = URL(urls.getString(id)).openConnection() as HttpURLConnection
                    c.connectTimeout = minOf(5000, left)
                    c.readTimeout = minOf(5000, left)
                    c.inputStream.bufferedReader().use { it.readText() }
                }
                app.engine.addBeacon(body)
                ok++
            } catch (e: Exception) {
                failed++
            }
        }
        if (ok > 0 && failed == 0) lastOkAt = now()
        lastResult = "beacons: $ok updated, $failed failed"
    }
}
