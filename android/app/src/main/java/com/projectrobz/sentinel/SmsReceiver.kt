package com.projectrobz.sentinel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/**
 * Checks each incoming text and warns when it impersonates an institution. Without the
 * default SMS role Android does not let an app hide a text, so this build warns; hiding
 * (quarantine) needs Sentinel to be the default SMS app (milestone 2).
 *
 * Android calls onReceive on the main thread; the check runs on a background thread
 * (goAsync, which allows about 10 seconds), first refreshing the institution's beacon if it
 * is stale, so the text's claim can be confirmed or denied without any timer.
 */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val parts = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        if (parts.isEmpty()) return
        val from = parts[0].originatingAddress ?: ""
        val app = SentinelApp.get(context)
        val pending = goAsync()
        kotlin.concurrent.thread {
            try {
                check(context, app, from, parts.joinToString("") { it.messageBody ?: "" })
            } finally {
                pending.finish()
            }
        }
    }

    private fun check(context: Context, app: SentinelApp, from: String, body: String) {
        BeaconFetcher.fresh(app, 4_000)
        val verdict = try {
            Verdict.fromItem(app.receive(Items.message("sms", from, body), nowSecs()))
        } catch (e: Exception) {
            // too long to check in locked memory (or any engine error): say so, never quote it
            Notifier.notChecked(context)
            return
        }
        app.record("sms", verdict)
        if (verdict.decision in setOf("quarantine", "warn")) Notifier.show(context, verdict)
    }
}
