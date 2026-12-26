package com.projectrobz.sentinel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.RestrictionsManager
import android.os.Bundle
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Workforce edition (W10): the company directory, its pin and any emergency stop, read from the
 * managed configuration that the company's device management (Intune, or any other that sets
 * Android app restrictions) gives this app. Keys are listed in res/xml/app_restrictions.xml.
 *
 * Read when the app starts and when Android says the configuration changed (a broadcast only
 * delivered while the app's process is running: no background work, no polling). Nothing here
 * reads the personal side of the phone: in a work profile, Android gives this app only the work
 * profile's own configuration.
 *
 * The directory must verify against the pin and the public registry; anything that does not is
 * refused, the reason kept for the status card, and the engine keeps what it had (an older
 * directory serial is also refused).
 */
object ManagedConfig {
    const val DIRECTORY = "company_directory"
    const val PIN = "directory_pin"
    const val STOP = "directory_stop"

    /** What the status card shows: the loaded company and serial, or why nothing loaded. */
    @Volatile var status: String = "No company directory (not managed by a company)"
        private set

    /** Apply one configuration bundle to the engine. Returns the status line. */
    fun apply(engine: SentinelEngine, config: Bundle, now: ULong): String {
        val directory = config.getString(DIRECTORY)?.takeIf { it.isNotBlank() }
        val pin = config.getString(PIN)?.takeIf { it.isNotBlank() }
        val result = when {
            directory == null && pin == null -> "No company directory (not managed by a company)"
            directory == null || pin == null -> "Company directory not loaded: the configuration needs both the directory and its pin"
            else -> try {
                engine.loadDirectory(directory, pin, now)
                val stop = config.getString(STOP)?.takeIf { it.isNotBlank() }
                val revoked = if (stop != null) engine.applyDirectoryStop(stop) else 0u
                val d = org.json.JSONArray(engine.directories())
                val names = (0 until d.length()).joinToString { i ->
                    val o = d.getJSONObject(i)
                    "${o.getString("company")} (directory ${o.getLong("serial")})"
                }
                "Company directory: $names" + if (revoked > 0u) ", $revoked key(s) revoked by an emergency stop" else ""
            } catch (e: Exception) {
                "Company directory refused: ${e.message}"
            }
        }
        status = result
        return result
    }

    /** Read the managed configuration now and apply it; save the engine state if it changed. */
    fun load(app: SentinelApp) {
        val rm = app.getSystemService(RestrictionsManager::class.java) ?: return
        val before = app.engine.directories()
        apply(app.engine, rm.applicationRestrictions, nowSecs())
        if (app.engine.directories() != before) app.saveState()
    }

    /** Re-read when the company changes the configuration while the app is running. */
    fun watch(app: SentinelApp) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                load(app)
            }
        }
        val filter = IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED)
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            app.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            app.registerReceiver(receiver, filter)
        }
    }
}
