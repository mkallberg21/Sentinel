package com.projectrobz.sentinel

import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter

/** The pairing link as a QR code, for the other phone's camera. */
fun qrBitmap(text: String, size: Int = 512): Bitmap {
    val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
    val px = IntArray(size * size) { i -> if (m.get(i % size, i / size)) 0xFF000000.toInt() else 0xFFFFFFFF.toInt() }
    return Bitmap.createBitmap(px, size, size, Bitmap.Config.ARGB_8888)
}

@Composable
fun GuardianCard(app: SentinelApp) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Family Guardian", fontWeight = FontWeight.Bold)
            Text(
                "Someone you trust is told when a high-risk scam reaches you. They never see the message, the number or who it claimed to be, and daily summaries give only a range, never exact counts.",
                style = MaterialTheme.typography.bodySmall,
            )
            ProtectMe(app)
            HorizontalDivider()
            LookAfter(app)
        }
    }
}

/** The protected person's side: pair with a guardian's link, send a summary, stop. */
@Composable
private fun ProtectMe(app: SentinelApp) {
    var paired by remember { mutableStateOf(Guardian.sender(app) != null) }
    var pairInput by remember { mutableStateOf("") }
    var note by remember { mutableStateOf(Guardian.sender(app)?.let { "Protected. Pairing code ${it.pairingCode()}." } ?: "") }
    val pending = pendingGuardianLink.value
    if (pending != null && pairInput.isEmpty()) pairInput = pending

    Text("Protect me", fontWeight = FontWeight.SemiBold)
    OutlinedTextField(
        value = pairInput, onValueChange = { pairInput = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
        label = { Text("Guardian's pairing link") },
    )
    Button(onClick = {
        val l = pairInput
        pairInput = ""
        pendingGuardianLink.value = null
        kotlin.concurrent.thread {
            note = Guardian.pair(app, l).fold(
                { paired = true; "Paired. Code $it: check it matches their screen." },
                { "That link was not accepted: ${it.message}" },
            )
        }
    }, enabled = pairInput.isNotBlank()) { Text(if (paired) "Pair with a new guardian" else "Protect me") }
    if (paired) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                kotlin.concurrent.thread {
                    note = if (Guardian.sendSummary(app)) "Today's summary was sent." else "Saved; it will be sent when the service can be reached."
                }
            }) { Text("Send today's summary") }
            TextButton(onClick = { Guardian.stop(app, guardianRole = false); paired = false; note = "Stopped. Your guardian gets no more alerts." }) {
                Text("Stop")
            }
        }
    }
    if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
}

/** The guardian's side: show a pairing link, collect alerts (also in the background), stop. */
@Composable
private fun LookAfter(app: SentinelApp) {
    val ctx = LocalContext.current
    var link by remember { mutableStateOf(Guardian.side(app)?.pairingUri() ?: "") }
    var code by remember { mutableStateOf(Guardian.side(app)?.pairingCode() ?: "") }

    Text("I look after someone", fontWeight = FontWeight.SemiBold)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { link = Guardian.becomeGuardian(app); code = "" }) {
            Text(if (link.isEmpty()) "Show a pairing code" else "Start a new pairing")
        }
        if (link.isNotEmpty()) {
            TextButton(onClick = { Guardian.stop(app, guardianRole = true); link = ""; code = "" }) { Text("Stop") }
        }
    }
    if (link.isNotEmpty()) {
        val bmp = remember(link) { qrBitmap(link).asImageBitmap() }
        Image(bmp, contentDescription = "Pairing code to scan", modifier = Modifier.size(200.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                val i = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link)
                ctx.startActivity(Intent.createChooser(i, "Share the pairing link"))
            }) { Text("Share link") }
            Button(onClick = {
                kotlin.concurrent.thread {
                    val n = Guardian.collect(app)
                    code = Guardian.side(app)?.pairingCode() ?: ""
                    if (n == null) Guardian.alerts.add("Could not reach the service.")
                }
            }) { Text("Check for alerts") }
        }
        if (code.isNotEmpty()) Text("Code $code. It should match their screen.")
        Text(
            "This phone also checks about every 15 minutes while online and shows each alert as a notification.",
            style = MaterialTheme.typography.bodySmall,
        )
        for (a in Guardian.alerts.reversed().take(20)) Text(a, style = MaterialTheme.typography.bodySmall)
    }
}
