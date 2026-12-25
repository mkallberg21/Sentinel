package com.projectrobz.sentinel

import android.content.Context
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject
import uniffi.sentinel_ffi.ObliviousRequest
import uniffi.sentinel_ffi.newReporterSecret
import uniffi.sentinel_ffi.numberReport
import uniffi.sentinel_ffi.reporterRegistration
import uniffi.sentinel_ffi.senderReport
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

    /** Oblivious relay in front of the service (RFC 9458); empty to talk to it directly. */
    fun oblivious(c: Context): String = prefs(c).getString("oblivious", "") ?: ""

    fun setOblivious(c: Context, url: String): Boolean {
        val u = url.trim().trimEnd('/')
        val ok = u.isEmpty() || u.startsWith("https://") || u.startsWith("http://127.0.0.1") || u.startsWith("http://10.0.2.2")
        if (ok) prefs(c).edit().putString("oblivious", u).apply()
        return ok
    }

    /** The gateway's key, per oblivious relay address, kept for the life of the process. */
    @Volatile internal var keys: Pair<String, ByteArray>? = null

    private fun bytes(url: String, method: String = "GET", type: String? = null, body: ByteArray? = null, bearer: String? = null): Pair<Int, ByteArray>? = try {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 5000
        c.readTimeout = 15000
        c.requestMethod = method
        bearer?.let { c.setRequestProperty("authorization", "Bearer $it") }
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("content-type", type ?: "application/json")
            c.outputStream.use { it.write(body) }
        }
        val code = c.responseCode
        code to ((if (code < 400) c.inputStream else c.errorStream)?.use { it.readBytes() } ?: ByteArray(0))
    } catch (e: Exception) {
        null
    }

    /**
     * One request to the service: through the oblivious relay when one is set (the
     * service then never sees this phone's address), else directly.
     */
    fun call(app: Context, method: String, path: String, body: String?, bearer: String? = null): Pair<Int, String>? {
        val o = oblivious(app)
        if (o.isNotEmpty()) {
            var retried = false
            while (true) {
                val kept = keys?.takeIf { it.first == o }?.second
                val k = kept
                    ?: bytes("$o/ohttp-keys")?.takeIf { it.first == 200 }?.second?.also { keys = o to it }
                    ?: return null
                try {
                    val req = ObliviousRequest(k, method, path, if (body != null) "application/json" else "", bearer?.let { "Bearer $it" } ?: "", (body ?: "").toByteArray())
                    val (code, enc) = bytes("$o/", "POST", "message/ohttp-req", req.encapsulated()) ?: return null
                    // 400: the gateway could not open the request, so it was never acted on.
                    // Its key changed since ours was fetched (docs/OPERATIONS.md): fetch it
                    // again and send once more.
                    if (code == 400 && kept != null && !retried) {
                        keys = null
                        retried = true
                        continue
                    }
                    if (code != 200) return null
                    val r = req.open(enc)
                    return r.status.toInt() to String(r.body)
                } catch (e: Exception) {
                    return null
                }
            }
        }
        val base = relay(app).takeIf { it.isNotEmpty() } ?: return null
        val (code, b) = bytes("$base$path", method, null, body?.toByteArray(), bearer) ?: return null
        return code to String(b)
    }

    private fun get(app: Context, path: String): String? = call(app, "GET", path, null)?.takeIf { it.first == 200 }?.second

    private fun post(app: Context, path: String, body: String): Int = call(app, "POST", path, body)?.first ?: -1

    /** Load the reported-store and lookalike-watch lists into the engine. Call off the main thread. */
    fun refresh(app: SentinelApp) {
        val r = relay(app)
        if (r.isEmpty()) return
        get(app, "/v1/intel/shops")?.let {
            prefs(app).edit().putString("list", it).apply()
            runCatching { app.engine.setShopIntel(it) }
        }
        val now = (System.currentTimeMillis() / 1000).toULong()
        // a newer signed registry (verified against the root key in the app; older refused)
        get(app, "/v1/registry")?.let { runCatching { app.engine.updateRegistry(it, now) } }
        // signed threat advisories (refused unless signed by a key the registry lists)
        get(app, "/v1/advisories")?.let { runCatching { app.engine.setAdvisories(it, now) } }
    }

    /** Check a link. Call off the main thread (the domain-age lookup uses the network). */
    fun check(app: SentinelApp, url: String): Result? {
        val page = JSONObject().put("url", url.trim())
        val r = relay(app)
        if (r.isNotEmpty()) {
            siteOf(url.trim())?.let { site ->
                get(app, "/v1/domain-age/$site")?.let { body ->
                    val reg = JSONObject(body).optLong("registered", 0)
                    if (reg > 0) page.put("domain_age_days", ((nowSecs().toLong() - reg) / 86_400).coerceAtLeast(0))
                }
            }
        }
        return try {
            val o = JSONObject(app.engine.checkShop(page.toString()))
            WeeklyReports.onShop(app, o.toString())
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
    fun report(app: SentinelApp, url: String): String = sendReport(app) { list, secret -> shopReport(url.trim(), list, secret) }

    /** Report a phone number that called or texted as a scam (same threshold as stores). */
    fun reportNumber(app: SentinelApp, number: String): String = sendReport(app) { list, secret -> numberReport(number.trim(), list, secret) }

    /** Report a text sender (short code or sender ID, channel "sms") or an email address
     *  (channel "email") as a scam. Only its keyed fingerprint is sent; never a domain. */
    fun reportSender(app: SentinelApp, channel: String, sender: String): String =
        sendReport(app) { list, secret -> senderReport(channel, sender.trim(), list, secret) }

    private fun sendReport(app: SentinelApp, make: (String, String) -> String): String {
        val r = relay(app)
        if (r.isEmpty()) return "Set the relay address in Sentinel first."
        val p = prefs(app)
        val list = get(app, "/v1/intel/shops") ?: return "The relay could not be reached."
        p.getString("reporter", null)?.let { old ->
            SecureStore.put(app, "shop.reporter", old)
            p.edit().remove("reporter").commit()
        }
        val secret = SecureStore.get(app, "shop.reporter") ?: newReporterSecret().also { SecureStore.put(app, "shop.reporter", it) }
        if (p.getString("registered", "") != r) {
            val bits = JSONObject(list).optInt("pow_bits", 20)
            val code = post(app, "/v1/intel/register", reporterRegistration(secret, bits.toUInt()))
            if (code != 201) return "Could not register with the relay ($code)."
            p.edit().putString("registered", r).apply()
        }
        val body = try { make(list, secret) } catch (e: Exception) { return "That could not be reported." }
        val code = post(app, "/v1/intel/report", body)
        return if (code == 202) "Reported. Thank you." else "The report was not accepted ($code)."
    }
}
