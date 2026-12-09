package com.projectrobz.sentinel

import android.app.Application
import android.content.Context
import androidx.compose.runtime.mutableStateListOf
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
        engine = SentinelEngine.sample("balanced", nowSecs())
        Notifier.createChannel(this)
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

    fun record(channel: String, v: Verdict) {
        if (history.size >= 100) history.removeAt(0)
        history.add(LogEntry(System.currentTimeMillis(), channel, v))
    }

    companion object {
        fun get(ctx: Context): SentinelApp = ctx.applicationContext as SentinelApp
    }
}
