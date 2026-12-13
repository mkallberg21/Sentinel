package com.projectrobz.sentinel

import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject

/**
 * Fetches each enrolled institution's contact beacon every minute (S5).
 *
 * The design fetches through an oblivious relay so the institution never learns which
 * customer checked. The relay is not built yet: this development build fetches directly,
 * which exposes the phone's IP address to the institution. Do not ship this to customers
 * before the relay is in place (docs/ANDROID.md).
 */
object BeaconFetcher {
    private val pool = Executors.newSingleThreadScheduledExecutor()
    @Volatile var lastResult: String = "not fetched yet"
        private set
    /** Fetch rounds since the process started (energy measurement, docs/energy/). */
    @Volatile var rounds: Long = 0
        private set

    fun start(app: SentinelApp) {
        pool.scheduleWithFixedDelay({ fetchAll(app); runCatching { WeeklyReports.roll(app) } }, 0, 60, TimeUnit.SECONDS)
    }

    /** Fetch now (also used by Verify caller). Call off the main thread. */
    @Synchronized
    fun fetchAll(app: SentinelApp) {
        rounds++
        val urls = JSONObject(app.engine.beaconUrls())
        var ok = 0
        var failed = 0
        for (id in urls.keys()) {
            if (id !in app.enrolled) continue
            try {
                // through the service (and the oblivious relay when set), so the institution
                // never learns which phone downloaded its beacon; directly only when no
                // service is configured
                val body = if (ShopCheck.relay(app).isNotEmpty() || ShopCheck.oblivious(app).isNotEmpty()) {
                    ShopCheck.call(app, "GET", "/v1/beacon/$id", null)?.takeIf { it.first == 200 }?.second
                        ?: throw java.io.IOException("service")
                } else {
                    val c = URL(urls.getString(id)).openConnection() as HttpURLConnection
                    c.connectTimeout = 5000
                    c.readTimeout = 5000
                    c.inputStream.bufferedReader().use { it.readText() }
                }
                app.engine.addBeacon(body)
                ok++
            } catch (e: Exception) {
                failed++
            }
        }
        lastResult = "beacons: $ok updated, $failed failed"
    }
}
