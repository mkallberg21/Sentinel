package com.projectrobz.sentinel

import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.GuardianSender
import uniffi.sentinel_ffi.GuardianSide

/**
 * Family Guardian (S9) on Android, in both roles, for a household:
 *  - "Protect me": after the engine stops a high-risk scam, or when the person asks their
 *    institution's fraud team for help, a sealed, fixed-size alert with no text field goes to
 *    each of their guardians (up to [MAX_GUARDIANS]);
 *  - "I look after someone": a caregiver looks after up to [MAX_PEOPLE] people, each with
 *    their own pairing link (and QR code) and a name that stays on this phone.
 *
 * Requests go through ShopCheck.call, so the privacy relay applies here too. Pairing keys are
 * in SecureStore; the rest is in no-backup app storage and holds no message content.
 */
object Guardian {
    /** A caregiver looks after at most this many people (the Household plan's size). */
    const val MAX_PEOPLE = 5

    /** A person can have at most this many guardians. */
    const val MAX_GUARDIANS = 3

    private fun prefs(c: Context) = c.getSharedPreferences("guardian", Context.MODE_PRIVATE)

    /** Alert texts shown to the guardian, each starting with the person's name. */
    val alerts = mutableStateListOf<String>()

    /** One person this phone looks after. */
    class Person(val name: String, val side: GuardianSide)

    // ------------------------------------------------------------------ storage

    // a single pairing saved by an earlier build (prefs, then SecureStore) becomes the first
    // entry of the list
    private fun legacy(c: Context, name: String): String? {
        prefs(c).getString(name, null)?.let { old ->
            SecureStore.put(c, "guardian.$name", old)
            prefs(c).edit().remove(name).commit()
        }
        return SecureStore.get(c, "guardian.$name")
    }

    @Synchronized
    private fun sidesJson(c: Context): JSONArray {
        legacy(c, "side")?.let { old ->
            val a = JSONArray(SecureStore.get(c, "guardian.sides") ?: "[]")
            a.put(JSONObject().put("name", "").put("state", old))
            SecureStore.put(c, "guardian.sides", a.toString())
            SecureStore.put(c, "guardian.side", null)
        }
        return JSONArray(SecureStore.get(c, "guardian.sides") ?: "[]")
    }

    @Synchronized
    private fun sendersJson(c: Context): JSONArray {
        legacy(c, "sender")?.let { old ->
            val a = JSONArray(SecureStore.get(c, "guardian.senders") ?: "[]")
            a.put(old)
            SecureStore.put(c, "guardian.senders", a.toString())
            SecureStore.put(c, "guardian.sender", null)
        }
        return JSONArray(SecureStore.get(c, "guardian.senders") ?: "[]")
    }

    private fun saveSides(c: Context, people: List<Person>) {
        val a = JSONArray()
        people.forEach { a.put(JSONObject().put("name", it.name).put("state", it.side.stateJson())) }
        SecureStore.put(c, "guardian.sides", if (people.isEmpty()) null else a.toString())
    }

    private fun saveSenders(c: Context, s: List<GuardianSender>) {
        val a = JSONArray()
        s.forEach { a.put(it.stateJson()) }
        SecureStore.put(c, "guardian.senders", if (s.isEmpty()) null else a.toString())
    }

    /** The people this phone looks after, oldest first. */
    fun people(c: Context): List<Person> {
        val a = sidesJson(c)
        return (0 until a.length()).mapNotNull { i ->
            val o = a.getJSONObject(i)
            runCatching { Person(o.optString("name"), GuardianSide.fromState(o.getString("state"))) }.getOrNull()
        }
    }

    /** This phone's guardians, oldest first. */
    fun senders(c: Context): List<GuardianSender> {
        val a = sendersJson(c)
        return (0 until a.length()).mapNotNull { runCatching { GuardianSender.fromState(a.getString(it)) }.getOrNull() }
    }

    /** The first person looked after (older single-pairing callers). */
    fun side(c: Context): GuardianSide? = people(c).firstOrNull()?.side

    /** The first guardian (older single-pairing callers). */
    fun sender(c: Context): GuardianSender? = senders(c).firstOrNull()

    fun load(c: Context) {
        alerts.clear()
        val a = JSONArray(prefs(c).getString("alerts", "[]"))
        for (i in 0 until a.length()) alerts.add(a.getString(i))
        GuardianJob.sync(c)
    }

    private fun saveAlerts(c: Context) {
        val keep = alerts.takeLast(50)
        prefs(c).edit().putString("alerts", JSONArray(keep).toString()).apply()
    }

    // ------------------------------------------------------------------ caregiver side

    /** I look after someone: a new pairing link for one more person, or null at [MAX_PEOPLE]. */
    @Synchronized
    fun becomeGuardian(c: Context, name: String = ""): String? {
        val people = people(c)
        if (people.size >= MAX_PEOPLE) return null
        val s = GuardianSide.generate()
        saveSides(c, people + Person(name.trim().take(30), s))
        GuardianJob.sync(c)
        return s.pairingUri()
    }

    /** Stop looking after one person: forget their keys (their alerts already shown stay). */
    @Synchronized
    fun stopPerson(c: Context, index: Int) {
        saveSides(c, people(c).filterIndexed { i, _ -> i != index })
        GuardianJob.sync(c)
    }

    /** Stop one role completely: forget every key of that role. */
    @Synchronized
    fun stop(c: Context, guardianRole: Boolean) {
        if (guardianRole) {
            saveSides(c, emptyList())
            alerts.clear()
            saveAlerts(c)
        } else {
            saveSenders(c, emptyList())
            prefs(c).edit().remove("outbox").apply()
        }
        GuardianJob.sync(c)
    }

    /** Who an alert is about, as the caregiver named them. */
    fun label(name: String, index: Int) = name.ifBlank { "Person ${index + 1}" }

    /** Guardian: collect new alerts and return their texts, or null when unreachable. Off the main thread. */
    @Synchronized
    fun collectTexts(app: SentinelApp): List<String>? {
        val people = people(app)
        val texts = mutableListOf<String>()
        var reached = people.isEmpty()
        people.forEachIndexed { i, p ->
            val (code, body) = ShopCheck.call(app, "GET", "/v1/guardian", null, p.side.readToken()) ?: return@forEachIndexed
            if (code != 200) return@forEachIndexed
            reached = true
            val list = JSONArray(body)
            for (j in 0 until list.length()) {
                val t = runCatching { JSONObject(p.side.open(list.get(j).toString())).getString("text") }
                    .getOrDefault("An alert was refused.")
                texts.add("${label(p.name, i)}: $t")
            }
        }
        saveSides(app, people)
        alerts.addAll(texts)
        saveAlerts(app)
        return if (reached) texts else null
    }

    /** Guardian: collect new alerts. Off the main thread. Returns how many arrived, or null when unreachable. */
    fun collect(app: SentinelApp): Int? = collectTexts(app)?.size

    // ------------------------------------------------------------------ protected side

    /** Protect me: accept a guardian's link and tell their device. Returns the code to compare. Off the main thread. */
    @Synchronized
    fun pair(app: SentinelApp, uri: String): Result<String> = runCatching {
        val have = senders(app)
        check(have.size < MAX_GUARDIANS) { "you already have $MAX_GUARDIANS guardians; stop one first" }
        val s = GuardianSender.pair(uri.trim())
        check(have.none { it.mailbox() == s.mailbox() }) { "you are already paired with this guardian" }
        val code = ShopCheck.call(app, "POST", "/v1/guardian/${s.mailbox()}", s.paired(nowSecs()))?.first
        check(code != null && code in 200..299) { "the service could not be reached ($code)" }
        saveSenders(app, have + s)
        GuardianJob.sync(app)
        s.pairingCode()
    }

    /** Protect me: stop one guardian. */
    @Synchronized
    fun stopGuardian(c: Context, index: Int) {
        val all = senders(c)
        val gone = all.getOrNull(index)?.mailbox() ?: return
        saveSenders(c, all.filterIndexed { i, _ -> i != index })
        val out = outbox(c)
        val left = JSONArray()
        for (i in 0 until out.length()) if (out.getJSONObject(i).getString("m") != gone) left.put(out.getJSONObject(i))
        prefs(c).edit().putString("outbox", left.toString()).commit()
        GuardianJob.sync(c)
    }

    /** Protect me: send today's summary (a proven band, never exact counts) to every guardian now. Off the main thread. */
    @Synchronized
    fun sendSummary(app: SentinelApp): Boolean {
        val all = senders(app)
        if (all.isEmpty()) return false
        all.forEach { s -> enqueue(app, s.mailbox(), listOf(s.summaryNow(nowSecs()))) }
        saveSenders(app, all)
        return flush(app) == 0
    }

    /** After an engine outcome: send any alert it calls for, to every guardian. Off the main thread. */
    @Synchronized
    fun after(app: SentinelApp, outcomeJson: String, actionKind: String? = null) {
        val all = senders(app)
        if (all.isEmpty()) return
        all.forEach { s ->
            val envs = runCatching {
                if (actionKind != null) s.onAction(actionKind, outcomeJson, nowSecs()) else s.onItem(outcomeJson, nowSecs())
            }.getOrDefault(emptyList())
            // queue first, so an alert is not lost when the network is down
            enqueue(app, s.mailbox(), envs)
        }
        saveSenders(app, all)
        flush(app)
    }

    /**
     * Caregiver mode: the person asked their institution's fraud team for help
     * ([MemberAlerts]); tell every guardian too. Off the main thread.
     */
    @Synchronized
    fun memberAlert(app: SentinelApp, kind: String) {
        val all = senders(app)
        if (all.isEmpty()) return
        all.forEach { s -> enqueue(app, s.mailbox(), runCatching { s.onMemberAlert(kind, nowSecs()) }.getOrDefault(emptyList())) }
        saveSenders(app, all)
        flush(app)
    }

    // queued alerts: {"m": mailbox, "e": envelope}; plain strings from an earlier build go to
    // the first guardian
    private fun outbox(c: Context): JSONArray {
        val raw = JSONArray(prefs(c).getString("outbox", "[]"))
        val first = sender(c)?.mailbox()
        val out = JSONArray()
        for (i in 0 until raw.length()) {
            when (val v = raw.get(i)) {
                is JSONObject -> out.put(v)
                is String -> if (first != null) out.put(JSONObject().put("m", first).put("e", v))
            }
        }
        return out
    }

    private fun enqueue(app: SentinelApp, mailbox: String, envs: List<String>) {
        if (envs.isEmpty()) return
        val out = outbox(app)
        envs.forEach { out.put(JSONObject().put("m", mailbox).put("e", it)) }
        prefs(app).edit().putString("outbox", out.toString()).commit()
    }

    /** Protect me: post queued alerts. Returns how many are still queued. Off the main thread. */
    @Synchronized
    fun flush(app: SentinelApp): Int {
        if (senders(app).isEmpty()) return 0
        val out = outbox(app)
        val left = mutableListOf<JSONObject>()
        for (i in 0 until out.length()) {
            val o = out.getJSONObject(i)
            val code = ShopCheck.call(app, "POST", "/v1/guardian/${o.getString("m")}", o.getString("e"))?.first
            if (code == null || code !in 200..299) left.add(o)
        }
        val keep = left.takeLast(20 * MAX_GUARDIANS)
        prefs(app).edit().putString("outbox", JSONArray(keep).toString()).apply()
        return keep.size
    }
}
