package com.projectrobz.sentinel

import android.app.Application
import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import java.io.File
import uniffi.sentinel_ffi.SentinelEngine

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
        Notifier.createChannel(this)
        Guardian.load(this)
        BeaconFetcher.start(this)
    }

    /** Enroll from an institution's link; returns the institution id or null. */
    fun enroll(uri: String): String? = try {
        val id = engine.enrollFromUri(uri)
        if (id !in enrolled) enrolled.add(id)
        id
    } catch (e: Exception) {
        null
    }

    /** engine.receive, then any Family Guardian alert (sent off the main thread). */
    fun receive(itemJson: String, now: ULong): String {
        val out = engine.receive(itemJson, now)
        kotlin.concurrent.thread { Guardian.after(this, out) }
        return out
    }

    /** engine.checkAction, then any Family Guardian alert. */
    fun checkAction(kind: String, target: String, now: ULong): String {
        val out = engine.checkAction(Items.action(kind, target), now)
        kotlin.concurrent.thread { Guardian.after(this, out, kind) }
        return out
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
