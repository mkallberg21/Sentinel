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
    val ctx = LocalContext.current
    var link by remember { mutableStateOf(Guardian.side(app)?.pairingUri() ?: "") }
    var code by remember { mutableStateOf(Guardian.side(app)?.pairingCode() ?: "") }
    var pairInput by remember { mutableStateOf("") }
    var note by remember { mutableStateOf(Guardian.sender(app)?.let { "Paired. Code ${it.pairingCode()}" } ?: "") }
    val pending = pendingGuardianLink.value
    if (pending != null && pairInput.isEmpty()) pairInput = pending

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Family Guardian", fontWeight = FontWeight.Bold)
            Text(
                "Someone you trust is told when a high-risk scam reaches you. They never see the message, the number or who it claimed to be.",
                style = MaterialTheme.typography.bodySmall,
            )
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
                        { "Paired. Code $it: check it matches their screen." },
                        { "That link was not accepted: ${it.message}" },
                    )
                }
            }, enabled = pairInput.isNotBlank()) { Text("Protect me") }
            if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)

            OutlinedButton(onClick = { link = Guardian.becomeGuardian(app); code = "" }) {
                Text(if (link.isEmpty()) "I look after someone" else "Start a new pairing")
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
                for (a in Guardian.alerts.reversed().take(20)) Text(a, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}
