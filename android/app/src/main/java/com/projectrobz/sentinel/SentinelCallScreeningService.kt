package com.projectrobz.sentinel

import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection

/**
 * Runs the engine on each incoming call before it rings: the claimed institution from the
 * caller's number, STIR/SHAKEN status, and the institution's contact beacon (S5).
 *
 * Android gives a screening app about five seconds; the engine answers in milliseconds.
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
        // Android 11+: the carrier's STIR/SHAKEN result. PASSED is treated as level A; FAILED
        // means the network says the caller ID was spoofed. NOT_VERIFIED (most calls) is neither.
        val status = if (Build.VERSION.SDK_INT >= 30) details.callerNumberVerificationStatus else null
        val stir = if (status == Connection.VERIFICATION_STATUS_PASSED) "A" else null
        val stirFailed = status == Connection.VERIFICATION_STATUS_FAILED

        val verdict = try {
            Verdict.fromItem(app.receive(Items.message("call", number, "", stir, stirFailed), nowSecs()))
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
        // Device safety: a remote-access tool in control while a call rings is the setup for
        // the remote-access scam. Uses only installed apps, never the number or the call itself.
        val remote = try { DeviceScan.remoteControlNow(this) } catch (e: Exception) { emptyList() }
        if (remote.isNotEmpty()) Notifier.remoteAccessDuringCall(this, remote)
        if (verdict != null) {
            app.record("call", verdict)
            if (verdict.decision in setOf("warn", "block", "deliver-verified")) Notifier.show(this, verdict)
        }
    }
}
