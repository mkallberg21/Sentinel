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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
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
                "Someone you trust is told when a high-risk scam reaches you, or when you ask your bank or credit union's fraud team for help. They never see the message, the number or who it claimed to be, and daily summaries give only a range, never exact counts.",
                style = MaterialTheme.typography.bodySmall,
            )
            ProtectMe(app)
            HorizontalDivider()
            LookAfter(app)
        }
    }
}

/** The protected person's side: up to three guardians; pair, send a summary, stop one. */
@Composable
private fun ProtectMe(app: SentinelApp) {
    var version by remember { mutableIntStateOf(0) }
    val guardians = remember(version) { Guardian.senders(app) }
    var pairInput by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    val pending = pendingGuardianLink.value
    if (pending != null && pairInput.isEmpty()) pairInput = pending

    Text("Protect me", fontWeight = FontWeight.SemiBold)
    guardians.forEachIndexed { i, s ->
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Guardian ${i + 1}: pairing code ${s.pairingCode()}", modifier = Modifier.padding(top = 12.dp))
            TextButton(onClick = {
                Guardian.stopGuardian(app, i)
                version++
                note = "Stopped. That guardian gets no more alerts."
            }) { Text("Stop") }
        }
    }
    if (guardians.size < Guardian.MAX_GUARDIANS) {
        OutlinedTextField(
            value = pairInput, onValueChange = { pairInput = it }, modifier = Modifier.fillMaxWidth().testTag("guardian-link"), singleLine = true,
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
                version++
            }
        }, enabled = pairInput.isNotBlank()) { Text(if (guardians.isEmpty()) "Protect me" else "Add another guardian") }
    } else {
        Text("You have ${Guardian.MAX_GUARDIANS} guardians, the most Sentinel allows.", style = MaterialTheme.typography.bodySmall)
    }
    if (guardians.isNotEmpty()) {
        OutlinedButton(onClick = {
            kotlin.concurrent.thread {
                note = if (Guardian.sendSummary(app)) "Today's summary was sent." else "Saved; it will be sent when the service can be reached."
            }
        }) { Text("Send today's summary") }
    }
    if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
}

/** The caregiver's side: up to five people, each with a name, a pairing link and alerts. */
@Composable
private fun LookAfter(app: SentinelApp) {
    val ctx = LocalContext.current
    var version by remember { mutableIntStateOf(0) }
    val people = remember(version) { Guardian.people(app) }
    var shown by remember { mutableStateOf(-1) }
    var name by remember { mutableStateOf("") }

    Text("I look after someone", fontWeight = FontWeight.SemiBold)
    if (people.isNotEmpty()) {
        Text("Up to ${Guardian.MAX_PEOPLE} people. Names stay on this phone.", style = MaterialTheme.typography.bodySmall)
    }
    people.forEachIndexed { i, p ->
        val code = p.side.pairingCode()
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                "${Guardian.label(p.name, i)}: " + (code?.let { "paired, code $it" } ?: "waiting for them to pair"),
                modifier = Modifier.padding(top = 12.dp),
            )
            if (code == null) TextButton(onClick = { shown = i }) { Text("Show code") }
            TextButton(onClick = {
                Guardian.stopPerson(app, i)
                if (shown == i) shown = -1
                version++
            }) { Text("Stop") }
        }
    }
    if (people.size < Guardian.MAX_PEOPLE) {
        OutlinedTextField(
            value = name, onValueChange = { name = it.take(30) }, modifier = Modifier.fillMaxWidth().testTag("person-name"), singleLine = true,
            label = { Text("Their name, for example Mom (optional)") },
        )
        OutlinedButton(onClick = {
            if (Guardian.becomeGuardian(app, name) != null) {
                name = ""
                version++
                shown = Guardian.people(app).size - 1
            }
        }) { Text(if (people.isEmpty()) "Show a pairing code" else "Add another person") }
    }
    val link = people.getOrNull(shown)?.side?.pairingUri()
    if (link != null) {
        val bmp = remember(link) { qrBitmap(link).asImageBitmap() }
        Text("For ${Guardian.label(people[shown].name, shown)}: scan this on their phone.")
        Image(bmp, contentDescription = "Pairing code to scan", modifier = Modifier.size(200.dp))
        OutlinedButton(onClick = {
            val i = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link)
            ctx.startActivity(Intent.createChooser(i, "Share the pairing link"))
        }) { Text("Share link") }
    }
    if (people.isNotEmpty()) {
        Button(onClick = {
            kotlin.concurrent.thread {
                val n = Guardian.collect(app)
                if (n == null) Guardian.alerts.add("Could not reach the service.")
                version++
            }
        }) { Text("Check for alerts") }
        Text(
            "This phone also checks about every 15 minutes while online and shows each alert as a notification.",
            style = MaterialTheme.typography.bodySmall,
        )
        for (a in Guardian.alerts.reversed().take(20)) Text(a, style = MaterialTheme.typography.bodySmall)
    }
}
