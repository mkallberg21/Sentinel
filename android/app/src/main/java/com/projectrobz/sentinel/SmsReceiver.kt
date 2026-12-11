package com.projectrobz.sentinel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/**
 * Checks each incoming text and warns when it impersonates an institution. Without the
 * default SMS role Android does not let an app hide a text, so this build warns; hiding
 * (quarantine) needs Sentinel to be the default SMS app (milestone 2).
 */
class SmsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val parts = Telephony.Sms.Intents.getMessagesFromIntent(intent) ?: return
        if (parts.isEmpty()) return
        val from = parts[0].originatingAddress ?: ""
        val app = SentinelApp.get(context)
        val verdict = try {
            Verdict.fromItem(app.receive(Items.message("sms", from, parts.joinToString("") { it.messageBody ?: "" }), nowSecs()))
        } catch (e: Exception) {
            // too long to check in locked memory (or any engine error): say so, never quote it
            Notifier.notChecked(context)
            return
        }
        app.record("sms", verdict)
        if (verdict.decision in setOf("quarantine", "warn")) Notifier.show(context, verdict)
    }
}
