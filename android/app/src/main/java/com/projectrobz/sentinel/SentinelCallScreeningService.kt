package com.projectrobz.sentinel

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection

/**
 * Runs the engine on each incoming call before it rings: the claimed institution from the
 * caller's number, STIR/SHAKEN status, and the institution's contact beacon (S5).
 *
 * Android gives a screening app about five seconds. The answer is worked out on a
 * background thread (Android calls onScreenCall on the main thread): first the
 * institution's beacon is refreshed if it is stale, with a 2.5-second deadline, then the
 * engine answers in milliseconds. There is no timer keeping beacons fresh in between.
 * If the engine cannot settle the item the call is allowed with a notice: blocking a call
 * because of an internal error could block a real emergency.
 */
class SentinelCallScreeningService : CallScreeningService() {
    override fun onScreenCall(details: Call.Details) {
        if (details.callDirection != Call.Details.DIRECTION_INCOMING) {
            respondToCall(details, CallResponse.Builder().build())
            return
        }
        val app = SentinelApp.get(this)
        val number = details.handle?.schemeSpecificPart ?: ""
        val stir = if (Build.VERSION.SDK_INT >= 30 &&
            details.callerNumberVerificationStatus == Connection.VERIFICATION_STATUS_PASSED
        ) "A" else null
        kotlin.concurrent.thread { screen(details, app, number, stir) }
    }

    private fun screen(details: Call.Details, app: SentinelApp, number: String, stir: String?) {
        BeaconFetcher.fresh(app, 2_500)
        val verdict = try {
            Verdict.fromItem(app.receive(Items.message("call", number, "", stir), nowSecs()))
        } catch (e: Exception) {
            null
        }
        val r = CallResponse.Builder()
        when (verdict?.decision) {
            "block" -> r.setDisallowCall(true).setRejectCall(true).setSkipNotification(false)
            "silence" -> r.setSilenceCall(true)
            else -> {}
        }
        respondToCall(details, r.build())
        if (verdict != null) {
            app.record("call", verdict)
            if (verdict.decision in setOf("warn", "block", "deliver-verified")) Notifier.show(this, verdict)
        }
    }
}
