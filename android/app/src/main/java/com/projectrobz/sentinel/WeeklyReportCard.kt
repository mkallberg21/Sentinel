package com.projectrobz.sentinel

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** "This week so far", chat-app checks, and the weekly email. Counts only. */
@Composable
fun WeeklyReportCard(app: SentinelApp) {
    val ctx = LocalContext.current
    var email by remember { mutableStateOf(WeeklyReports.subscription(app)?.optString("email") ?: "") }
    var note by remember { mutableStateOf("") }
    var subscribed by remember { mutableStateOf(WeeklyReports.subscription(app) != null) }
    val week = remember(app.history.size) { runCatching { WeeklyReports.current(app) }.getOrNull() }
    val chatOn = remember(app.history.size) { ChatNotificationListener.enabled(app) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Weekly report", fontWeight = FontWeight.Bold)
            if (week != null) {
                val rows = listOf(
                    "Calls" to "calls", "Texts" to "texts", "Emails" to "emails", "Chat apps" to "chats",
                    "Links and sites" to "links", "Online stores" to "shops",
                )
                val caught = rows.sumOf { (_, k) -> week.getJSONObject(k).let { it.getInt("warned") + it.getInt("stopped") } }
                Text("This week so far: $caught caught", style = MaterialTheme.typography.titleMedium)
                for ((label, k) in rows) {
                    val c = week.getJSONObject(k)
                    if (c.getInt("checked") > 0) {
                        Text("$label: ${c.getInt("checked")} checked, ${c.getInt("warned")} warned, ${c.getInt("stopped")} stopped", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            Text(
                if (chatOn) "Chat apps are checked (WhatsApp, Messenger, Instagram, Telegram, Signal, dating apps and more)."
                else "Chat apps are not checked yet. Scams that start on social media and chat apps cost people the most.",
                style = MaterialTheme.typography.bodySmall,
            )
            if (!chatOn) {
                var disclose by remember { mutableStateOf(false) }
                if (disclose) {
                    DisclosureDialog(Disclosure.CHAT_APPS, onAgree = {
                        disclose = false
                        ctx.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    }, onDismiss = { disclose = false })
                }
                OutlinedButton(onClick = { disclose = true }) { Text("Check my chat apps") }
            }
            Text(
                "Get a weekly email of what Sentinel caught. It is built from counts only: we never see your messages, calls or who contacted you.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(
                value = email, onValueChange = { email = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("Email address") }, enabled = !subscribed,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!subscribed) {
                    Button(onClick = {
                        val e = email
                        kotlin.concurrent.thread {
                            note = WeeklyReports.subscribe(app, e)
                            subscribed = WeeklyReports.subscription(app) != null
                        }
                    }, enabled = email.contains('@')) { Text("Email me weekly") }
                } else {
                    OutlinedButton(onClick = {
                        kotlin.concurrent.thread {
                            note = WeeklyReports.unsubscribe(app)
                            subscribed = false
                        }
                    }) { Text("Stop the weekly email") }
                }
            }
            if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
        }
    }
}
