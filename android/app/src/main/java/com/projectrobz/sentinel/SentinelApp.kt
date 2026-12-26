package com.projectrobz.sentinel

import android.app.Application
import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import java.io.File
import uniffi.sentinel_ffi.SentinelEngine
import uniffi.sentinel_ffi.enrollmentLinkInstitution

fun nowSecs(): ULong = (System.currentTimeMillis() / 1000).toULong()

/** One line in the on-screen history. Labels only: no numbers, text or links are kept. */
data class LogEntry(val atMillis: Long, val channel: String, val verdict: Verdict)

class SentinelApp : Application() {
    lateinit var engine: SentinelEngine
        private set
    val history = mutableStateListOf<LogEntry>()
    /** Institutions this device has enrolled with (ids only). */
    val enrolled = mutableStateListOf<String>()

    override fun onCreate() {
        super.onCreate()
        // Development builds run on the sample registry (fictional institutions). The
        // signed production registry is fetched and pinned in milestone 2.
        engine = startEngine()
        CallOptions.apply(this)
        restoreEnrollments()
        ManagedConfig.load(this)
        ManagedConfig.watch(this)
        Notifier.createChannel(this)
        Guardian.load(this)
        WeeklyReports.load(this)
        BeaconFetcher.start(this)
    }

    /**
     * Enroll from an institution's link; returns the institution id or null. The link
     * carries the pairwise secret, so it is kept only in SecureStore (Keystore-encrypted)
     * and replayed into the engine at start.
     */
    /** A link from outside the app (tapped or scanned): must be signed by the institution. */
    fun enrollFromLink(uri: String): String? = try {
        engine.enrollFromLink(uri, nowSecs())
        enroll(uri)
    } catch (e: Exception) {
        null
    }

    /** Enroll from a link already checked or saved by this app. */
    fun enroll(uri: String): String? = try {
        val id = engine.enrollFromUri(uri)
        if (id !in enrolled) enrolled.add(id)
        val saved = savedEnrollments().filterNot { enrollmentLinkInstitution(it) == id } + uri
        SecureStore.put(this, "enrollments", org.json.JSONArray(saved).toString())
        // caller verification: register this phone's key now, so its cooling period starts
        kotlin.concurrent.thread { CallerVerification.register(this, id) }
        id
    } catch (e: Exception) {
        null
    }

    /** Unenroll: forget the secret in the engine and delete the saved link. */
    fun unenroll(id: String): Boolean {
        val had = engine.unenroll(id)
        enrolled.remove(id)
        CallerVerification.forget(this, id)
        val saved = savedEnrollments().filterNot { enrollmentLinkInstitution(it) == id }
        SecureStore.put(this, "enrollments", org.json.JSONArray(saved).toString())
        return had
    }

    private fun savedEnrollments(): List<String> {
        val a = org.json.JSONArray(SecureStore.get(this, "enrollments") ?: "[]")
        return (0 until a.length()).map { a.getString(it) }
    }

    private fun restoreEnrollments() {
        for (u in savedEnrollments()) {
            runCatching { engine.enrollFromUri(u) }.getOrNull()?.let { if (it !in enrolled) enrolled.add(it) }
        }
    }

    /** engine.receive, then the weekly tally and any Family Guardian alert (off the main thread). */
    fun receive(itemJson: String, now: ULong): String {
        val out = engine.receive(itemJson, now)
        val channel = org.json.JSONObject(itemJson).optString("channel", "sms")
        kotlin.concurrent.thread {
            WeeklyReports.onItem(this, out, channel)
            Guardian.after(this, out)
        }
        return out
    }

    /** engine.checkAction, then the weekly tally and any Family Guardian alert. */
    fun checkAction(kind: String, target: String, now: ULong): String {
        val out = engine.checkAction(Items.action(kind, target), now)
        kotlin.concurrent.thread {
            WeeklyReports.onAction(this, out)
            if (kind == "open-link") {
                val level = when (org.json.JSONObject(out).optString("intervention")) {
                    "hold" -> "stop"
                    "warn" -> "warn"
                    else -> "ok"
                }
                WeeklyReports.onLink(this, level)
            }
            Guardian.after(this, out, kind)
        }
        return out
    }

    /** Verify caller: fresh beacons, then the engine's answer. Off the main thread. */
    fun verifyCaller(number: String, claimed: String): org.json.JSONObject {
        BeaconFetcher.fetchAll(this)
        val v = engine.verifyCaller(number, claimed, nowSecs())
        Guardian.after(this, v.outcomeJson)
        saveState()
        return org.json.JSONObject(v.checkJson)
    }

    fun record(channel: String, v: Verdict) {
        if (history.size >= 100) history.removeAt(0)
        history.add(LogEntry(System.currentTimeMillis(), channel, v))
        saveState()
    }

    // Rollback and replay protection across restarts (finding F-6): the newest registry
    // serial and the accepted Sender Pass nonces. No content. Kept out of backups.
    private val stateFile by lazy { File(noBackupFilesDir, "engine-state.json") }

    private fun startEngine(): SentinelEngine {
        val saved = runCatching { stateFile.readText() }.getOrNull()
        if (saved != null) {
            try {
                return SentinelEngine.sampleResumed(saved, "balanced", nowSecs())
            } catch (e: Exception) {
                // A stale registry is refused on purpose; start on the bundled one and keep
                // the saved file so the refusal is not silently forgotten.
                android.util.Log.w("Sentinel", "saved state refused: ${e.message}")
            }
        }
        return SentinelEngine.sample("balanced", nowSecs())
    }

    @Synchronized
    fun saveState() {
        runCatching {
            val tmp = File(noBackupFilesDir, "engine-state.json.tmp")
            tmp.writeText(engine.durableState())
            tmp.renameTo(stateFile)
        }
    }

    companion object {
        fun get(ctx: Context): SentinelApp = ctx.applicationContext as SentinelApp
    }
}
