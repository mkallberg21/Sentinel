package com.projectrobz.samplebank

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.projectrobz.sentinel.sdk.SentinelSdk
import org.json.JSONObject

/** Plain-language reasons for the pause screen, one per fixed signal. */
val REASONS = mapOf(
    "payee-flagged" to "This payee appeared in a message or call that looked like a scam.",
    "call-in-progress" to "You are on a phone call. Scammers often stay on the line while you pay.",
    "remote-control-active" to "Someone may be able to see or control your screen right now.",
)

/** What the sample bank does with Sentinel's answer: pause, or send. */
fun pauseReasons(answer: String): List<String> {
    val o = JSONObject(answer)
    if (!o.getBoolean("caution")) return emptyList()
    val s = o.getJSONArray("signals")
    return (0 until s.length()).map { REASONS[s.getString(it)] ?: "Sentinel suggests a pause." }
}

/**
 * A pretend bank's transfer screen. Before sending it asks Sentinel on this phone
 * (`transferCheck`), which answers only a yes or no and fixed signal names; the bank
 * shows its own pause screen. Fictional sample registry; nothing is sent anywhere.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sdk = SentinelSdk.sample(this)
        setContent { MaterialTheme { Surface { TransferScreen(sdk) } } }
    }
}

@Composable
fun TransferScreen(sdk: SentinelSdk) {
    var payee by remember { mutableStateOf("") }
    var amount by remember { mutableStateOf("") }
    var reasons by remember { mutableStateOf<List<String>?>(null) }
    var note by remember { mutableStateOf("") }
    Column(
        Modifier.padding(16.dp).verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text("Sample Bank", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text("A demo of the Sentinel SDK check an institution's app runs before sending money.", style = MaterialTheme.typography.bodySmall)
        Text("Try it: paste a scam text below to show Sentinel a message, then send money to the number in it.", style = MaterialTheme.typography.bodySmall)
        var message by remember { mutableStateOf("") }
        OutlinedTextField(value = message, onValueChange = { message = it }, label = { Text("A text you received (demo)") }, modifier = Modifier.fillMaxWidth())
        Button(onClick = {
            val item = JSONObject().put("channel", "sms").put("from", "+1 555 0199").put("body", message)
            val o = JSONObject(sdk.check(item.toString()))
            note = "Sentinel: " + o.getString("decision")
        }, enabled = message.isNotBlank()) { Text("Show this text to Sentinel") }
        if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)

        Text("Send money", fontWeight = FontWeight.SemiBold)
        OutlinedTextField(value = payee, onValueChange = { payee = it }, label = { Text("Pay to (name, phone or link)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = amount, onValueChange = { amount = it }, label = { Text("Amount") }, modifier = Modifier.fillMaxWidth())
        Button(onClick = {
            val r = pauseReasons(sdk.transferCheck(payee))
            if (r.isEmpty()) note = "Sent (demo): no reason for caution." else reasons = r
        }, enabled = payee.isNotBlank()) { Text("Send") }
    }
    reasons?.let { r ->
        AlertDialog(
            onDismissRequest = { reasons = null },
            title = { Text("Let's pause this payment") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    r.forEach { Text(it) }
                    Text("If someone is telling you to send this, hang up and call us on the number on your card.")
                }
            },
            confirmButton = { TextButton(onClick = { reasons = null; note = "Payment cancelled." }) { Text("Cancel payment") } },
            dismissButton = { TextButton(onClick = { reasons = null; note = "Sent (demo) after the warning." }) { Text("Send anyway") } },
        )
    }
}
