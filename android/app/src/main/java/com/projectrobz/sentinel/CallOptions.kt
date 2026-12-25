package com.projectrobz.sentinel

import android.content.Context

/**
 * Release switches for features built but not yet cleared to ship. Each one names what has
 * to happen before it is turned on; while off, the feature is hidden and inactive.
 */
object ReleaseSwitches {
    /** Change order 7. Turn on only after the IP attorney's review (docs/CHANGE-ORDERS.md). */
    const val SILENCE_REPORTED_CALLS = false

    /** Change order 3. Turn on only once a licensed breach data source serves the route. */
    const val EXPOSURE_CHECK = false

    /** Change order 9. Turn on only after legal review (docs/CHANGE-ORDERS.md). */
    const val POST_CALL_REVIEW = false
}

/**
 * Change order 7: the member may choose to silence calls from numbers on the published
 * reported-scam list (threshold intel). A number is on the list or not; there is no score
 * and the call audio is never used. Silenced calls still reach the call log and voicemail,
 * and a proven caller is never silenced. Off by default.
 */
object CallOptions {
    private fun prefs(c: Context) = c.getSharedPreferences("call-options", Context.MODE_PRIVATE)

    fun silenceReported(c: Context): Boolean =
        ReleaseSwitches.SILENCE_REPORTED_CALLS && prefs(c).getBoolean("silence-reported", false)

    fun setSilenceReported(app: SentinelApp, on: Boolean) {
        prefs(app).edit().putBoolean("silence-reported", on).apply()
        apply(app)
    }

    /** Hand the member's choice to the engine (at start and after each change). */
    fun apply(app: SentinelApp) = app.engine.setSilenceReportedCalls(silenceReported(app))
}
