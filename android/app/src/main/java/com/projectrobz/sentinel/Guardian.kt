package com.projectrobz.sentinel

import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.GuardianSender
import uniffi.sentinel_ffi.GuardianSide

/**
 * Family Guardian (S9) on Android, in both roles:
 *  - "Protect me": after the engine stops a high-risk scam, a sealed, fixed-size alert
 *    with no text field goes to the guardian's mailbox on the service;
 *  - "I look after someone": a pairing link (and QR code) to show them, and the alerts.
 *
 * Requests go through ShopCheck.call, so the privacy relay applies here too. State is
 * kept in no-backup app storage; it holds keys and counts, never message content.
 */
object Guardian {
    private fun prefs(c: Context) = c.getSharedPreferences("guardian", Context.MODE_PRIVATE)

    /** Alert texts shown to the guardian (built only from the alerts' fixed fields). */
    val alerts = mutableStateListOf<String>()

    // the pairing keys are secrets: kept encrypted under a Keystore key (SecureStore)
    private fun secret(c: Context, name: String): String? {
        prefs(c).getString(name, null)?.let { old ->
            // move a value saved by an earlier build into the secure store
            SecureStore.put(c, "guardian.$name", old)
            prefs(c).edit().remove(name).commit()
        }
        return SecureStore.get(c, "guardian.$name")
    }

    private fun keep(c: Context, name: String, value: String) = SecureStore.put(c, "guardian.$name", value)

    fun side(c: Context): GuardianSide? =
        secret(c, "side")?.let { runCatching { GuardianSide.fromState(it) }.getOrNull() }

    fun sender(c: Context): GuardianSender? =
        secret(c, "sender")?.let { runCatching { GuardianSender.fromState(it) }.getOrNull() }

    fun load(c: Context) {
        alerts.clear()
        val a = JSONArray(prefs(c).getString("alerts", "[]"))
        for (i in 0 until a.length()) alerts.add(a.getString(i))
    }

    private fun saveAlerts(c: Context) {
        val keep = alerts.takeLast(50)
        prefs(c).edit().putString("alerts", JSONArray(keep).toString()).apply()
    }

    /** I look after someone: a new pairing link. */
    fun becomeGuardian(c: Context): String {
        val s = GuardianSide.generate()
        keep(c, "side", s.stateJson())
        alerts.clear()
        saveAlerts(c)
        return s.pairingUri()
    }

    /** Protect me: accept the guardian's link and tell their device. Returns the code to compare. Off the main thread. */
    fun pair(app: SentinelApp, uri: String): Result<String> = runCatching {
        val s = GuardianSender.pair(uri.trim())
        val code = ShopCheck.call(app, "POST", "/v1/guardian/${s.mailbox()}", s.paired(nowSecs()))?.first
        check(code != null && code in 200..299) { "the service could not be reached ($code)" }
        keep(app, "sender", s.stateJson())
        s.pairingCode()
    }

    /** After an engine outcome: send any alert it calls for. Off the main thread. */
    @Synchronized
    fun after(app: SentinelApp, outcomeJson: String, actionKind: String? = null) {
        val s = sender(app) ?: return
        val envs = runCatching {
            if (actionKind != null) s.onAction(actionKind, outcomeJson, nowSecs()) else s.onItem(outcomeJson, nowSecs())
        }.getOrDefault(emptyList())
        keep(app, "sender", s.stateJson())
        // queue first, so an alert is not lost when the network is down
        val p = prefs(app)
        val out = JSONArray(p.getString("outbox", "[]"))
        envs.forEach { out.put(it) }
        val left = JSONArray()
        for (i in 0 until out.length()) {
            val code = ShopCheck.call(app, "POST", "/v1/guardian/${s.mailbox()}", out.getString(i))?.first
            if (code == null || code !in 200..299) left.put(out.getString(i))
        }
        p.edit().putString("outbox", JSONArray((0 until left.length()).map { left.getString(it) }.takeLast(20)).toString()).apply()
    }

    /** Guardian: collect new alerts. Off the main thread. Returns how many arrived, or null when unreachable. */
    @Synchronized
    fun collect(app: SentinelApp): Int? {
        val side = side(app) ?: return 0
        val (code, body) = ShopCheck.call(app, "GET", "/v1/guardian", null, side.readToken()) ?: return null
        if (code != 200) return null
        val list = JSONArray(body)
        val texts = (0 until list.length()).map { i ->
            runCatching { JSONObject(side.open(list.get(i).toString())).getString("text") }.getOrDefault("An alert was refused.")
        }
        keep(app, "side", side.stateJson())
        alerts.addAll(texts)
        saveAlerts(app)
        return texts.size
    }
}
