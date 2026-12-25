package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * Report a sender that is not a phone number: a text short code or sender ID, or an email
 * address. The same threshold as stores and numbers: once enough independent people report
 * it, Sentinel warns everyone it writes to. Only a keyed fingerprint leaves the phone.
 */
@Composable
fun ReportSenderCard(app: SentinelApp) {
    var channel by remember { mutableStateOf("sms") }
    var sender by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<String?>(null) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Report a scam sender", fontWeight = FontWeight.Bold)
            Text("A text from a short code or a name, or an email address. Phone numbers: use Verify caller above.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = channel == "sms", onClick = { channel = "sms"; result = null }, label = { Text("Text sender") })
                FilterChip(selected = channel == "email", onClick = { channel = "email"; result = null }, label = { Text("Email address") })
            }
            OutlinedTextField(
                value = sender,
                onValueChange = { sender = it; result = null },
                modifier = Modifier.fillMaxWidth().testTag("report-sender-field"),
                singleLine = true,
                label = { Text(if (channel == "sms") "Short code or sender name" else "Email address") },
            )
            OutlinedButton(onClick = {
                val c = channel
                val s = sender
                result = "Reporting..."
                kotlin.concurrent.thread {
                    result = try {
                        ShopCheck.reportSender(app, c, s)
                    } catch (e: Exception) {
                        "Not reported: ${e.message}"
                    }
                }
            }, enabled = sender.isNotBlank() && result == null) { Text("Report this sender as a scam") }
            result?.let { Text(it, fontWeight = FontWeight.Bold) }
        }
    }
}
