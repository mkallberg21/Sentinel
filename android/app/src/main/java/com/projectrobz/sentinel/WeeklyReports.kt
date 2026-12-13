package com.projectrobz.sentinel

import android.content.Context
import java.io.File
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.WeeklyReport

/**
 * Weekly protection report (docs/WEEKLY-REPORT.md). Every check feeds one weekly tally of
 * counts; when a week ends the finished week (counts only) is sent through the Sentinel
 * service and the oblivious relay, and the service emails the subscriber. No message text,
 * number, name or link is kept or sent.
 */
object WeeklyReports {
    private const val STATE = "weekly-report.json"
    private const val PENDING = "weekly-pending.json"
    private const val SUB = "report-subscription"
    @Volatile private var tally: WeeklyReport? = null

    fun load(ctx: Context) {
        val saved = runCatching { File(ctx.noBackupFilesDir, STATE).readText() }.getOrNull()
        tally = saved?.let { runCatching { WeeklyReport.fromState(it) }.getOrNull() } ?: WeeklyReport(nowSecs())
        after(ctx, tally!!.roll(nowSecs()))
    }

    private fun t(ctx: Context): WeeklyReport = tally ?: run { load(ctx); tally!! }

    fun onItem(app: SentinelApp, outcomeJson: String, channel: String) =
        after(app, runCatching { t(app).onItem(app.engine, outcomeJson, channel, nowSecs()) }.getOrDefault(""))

    fun onAction(ctx: Context, outcomeJson: String) =
        after(ctx, runCatching { t(ctx).onAction(outcomeJson, nowSecs()) }.getOrDefault(""))

    /** `level` is ok, warn or stop. Link Guard reports only the sites it stopped. */
    fun onLink(ctx: Context, level: String) = after(ctx, runCatching { t(ctx).onLink(level, nowSecs()) }.getOrDefault(""))

    fun onShop(ctx: Context, shopJson: String) = after(ctx, runCatching { t(ctx).onShop(shopJson, nowSecs()) }.getOrDefault(""))

    /** Called when the app opens and on Guardian jobs (no timer), so a quiet week still ends and is sent at the next of those. */
    fun roll(ctx: Context) = after(ctx, t(ctx).roll(nowSecs()))

    /** This week so far, for the card. */
    fun current(ctx: Context): JSONObject = JSONObject(t(ctx).currentJson())

    @Synchronized
    private fun after(ctx: Context, finished: String) {
        val dir = ctx.noBackupFilesDir
        runCatching {
            val tmp = File(dir, "$STATE.tmp")
            tmp.writeText(t(ctx).stateJson())
            tmp.renameTo(File(dir, STATE))
        }
        if (finished.isEmpty()) return
        // keep at most four unsent weeks; a report is only useful while it is recent
        val p = pending(ctx).apply { put(JSONObject(finished)) }
        while (p.length() > 4) p.remove(0)
        File(dir, PENDING).writeText(p.toString())
        kotlin.concurrent.thread { sendPending(ctx) }
    }

    private fun pending(ctx: Context): JSONArray =
        runCatching { JSONArray(File(ctx.noBackupFilesDir, PENDING).readText()) }.getOrDefault(JSONArray())

    fun subscription(ctx: Context): JSONObject? = SecureStore.get(ctx, SUB)?.let { runCatching { JSONObject(it) }.getOrNull() }

    /** Ask for the weekly email. Returns a line for the screen. Off the main thread. */
    fun subscribe(ctx: Context, email: String): String {
        val r = ShopCheck.call(ctx, "POST", "/v1/report/subscribe", JSONObject().put("email", email.trim()).toString())
            ?: return "Could not reach the Sentinel service. Set it on the home screen."
        return when (r.first) {
            200 -> {
                val o = JSONObject(r.second)
                SecureStore.put(ctx, SUB, JSONObject().put("subscription", o.getString("subscription")).put("token", o.getString("token")).put("email", email.trim()).toString())
                "Check your inbox at ${email.trim()} and confirm."
            }
            400 -> "That does not look like an email address."
            429 -> "A confirmation was already sent to that address today."
            else -> "The service could not send the confirmation (${r.first})."
        }
    }

    fun unsubscribe(ctx: Context): String {
        val s = subscription(ctx) ?: return "Not subscribed."
        val body = JSONObject().put("subscription", s.getString("subscription")).put("token", s.getString("token")).toString()
        ShopCheck.call(ctx, "POST", "/v1/report/unsubscribe", body)
        SecureStore.put(ctx, SUB, null)
        return "Weekly report stopped. Your address has been deleted."
    }

    /** Send finished weeks. A week the service refuses or already sent is dropped; on a network failure it is kept. */
    @Synchronized
    fun sendPending(ctx: Context) {
        val s = subscription(ctx) ?: return
        val p = pending(ctx)
        val keep = JSONArray()
        for (i in 0 until p.length()) {
            val body = JSONObject().put("subscription", s.getString("subscription")).put("token", s.getString("token")).put("report", p.getJSONObject(i))
            val r = ShopCheck.call(ctx, "POST", "/v1/report/week", body.toString())
            when {
                r == null || r.first >= 500 -> keep.put(p.getJSONObject(i))
                r.first == 409 -> keep.put(p.getJSONObject(i)) // not confirmed yet
                r.first == 401 -> SecureStore.put(ctx, SUB, null) // stopped from the email
            }
        }
        File(ctx.noBackupFilesDir, PENDING).writeText(keep.toString())
    }
}
