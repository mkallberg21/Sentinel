package com.projectrobz.sentinel

import android.content.Context
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject
import uniffi.sentinel_ffi.newReporterSecret
import uniffi.sentinel_ffi.reporterRegistration
import uniffi.sentinel_ffi.shopReport
import uniffi.sentinel_ffi.siteOf

/**
 * Shop Check on the phone: scam-store verdicts for links (shared from Facebook, Instagram
 * or any app, or opened with "Open with Sentinel"), and reports to the relay.
 *
 * Phones get links, not pages: Facebook and Instagram open links in their own in-app
 * browser, which no other app can read. So the phone checks the address (brand lookalike,
 * reported store, lookalike watch, throwaway address) and the domain's age.
 */
object ShopCheck {
    data class Result(
        val level: String,
        val headline: String,
        val why: List<String>,
        val brandSite: String?,
        val erased: Boolean,
    )

    private fun prefs(c: Context) = c.getSharedPreferences("shop", Context.MODE_PRIVATE)

    /** Relay address (https, or a local address for testing); empty when not set. */
    fun relay(c: Context): String = prefs(c).getString("relay", "") ?: ""

    fun setRelay(c: Context, url: String): Boolean {
        val u = url.trim().trimEnd('/')
        val ok = u.startsWith("https://") || u.startsWith("http://127.0.0.1") || u.startsWith("http://10.0.2.2")
        if (ok) prefs(c).edit().putString("relay", u).apply()
        return ok
    }

    private fun get(url: String): String? = try {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 5000
        c.readTimeout = 8000
        c.inputStream.bufferedReader().use { it.readText() }
    } catch (e: Exception) {
        null
    }

    private fun post(url: String, body: String): Int = try {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 5000
        c.readTimeout = 15000
        c.requestMethod = "POST"
        c.doOutput = true
        c.setRequestProperty("content-type", "application/json")
        c.outputStream.use { it.write(body.toByteArray()) }
        c.responseCode
    } catch (e: Exception) {
        -1
    }

    /** Load the reported-store and lookalike-watch lists into the engine. Call off the main thread. */
    fun refresh(app: SentinelApp) {
        val r = relay(app)
        if (r.isEmpty()) return
        get("$r/v1/intel/shops")?.let {
            prefs(app).edit().putString("list", it).apply()
            runCatching { app.engine.setShopIntel(it) }
        }
    }

    /** Check a link. Call off the main thread (the domain-age lookup uses the network). */
    fun check(app: SentinelApp, url: String): Result? {
        val page = JSONObject().put("url", url.trim())
        val r = relay(app)
        if (r.isNotEmpty()) {
            siteOf(url.trim())?.let { site ->
                get("$r/v1/domain-age/$site")?.let { body ->
                    val reg = JSONObject(body).optLong("registered", 0)
                    if (reg > 0) page.put("domain_age_days", ((nowSecs().toLong() - reg) / 86_400).coerceAtLeast(0))
                }
            }
        }
        return try {
            val o = JSONObject(app.engine.checkShop(page.toString()))
            val v = o.getJSONObject("verdict")
            val why = o.optJSONArray("why")
            Result(
                level = v.getString("level"),
                headline = v.getString("headline"),
                why = (0 until (why?.length() ?: 0)).map { why!!.getString(it) },
                brandSite = v.optString("brand_site").takeIf { it.startsWith("https://") },
                erased = o.getJSONObject("receipt").getJSONObject("report").optBoolean("verified"),
            )
        } catch (e: Exception) {
            null
        }
    }

    /** Report a store. Registers this phone's report key first (once). Off the main thread. */
    fun report(app: SentinelApp, url: String): String {
        val r = relay(app)
        if (r.isEmpty()) return "Set the relay address in Sentinel first."
        val p = prefs(app)
        val list = get("$r/v1/intel/shops") ?: return "The relay could not be reached."
        val secret = p.getString("reporter", null) ?: newReporterSecret().also { p.edit().putString("reporter", it).apply() }
        if (p.getString("registered", "") != r) {
            val bits = JSONObject(list).optInt("pow_bits", 20)
            val code = post("$r/v1/intel/register", reporterRegistration(secret, bits.toUInt()))
            if (code != 201) return "Could not register with the relay ($code)."
            p.edit().putString("registered", r).apply()
        }
        val code = post("$r/v1/intel/report", shopReport(url.trim(), list, secret))
        return if (code == 202) "Reported. Thank you." else "The report was not accepted ($code)."
    }
}
