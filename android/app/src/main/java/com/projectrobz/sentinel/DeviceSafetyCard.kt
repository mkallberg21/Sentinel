package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.json.JSONObject

private val HEAD = mapOf(
    "protected" to "No problems found.",
    "check" to "A few things are worth fixing.",
    "at_risk" to "Something here is commonly used against people.",
    "danger" to "Act now.",
)

/** Device safety: scan this phone, and check whether a password has leaked. */
@Composable
fun DeviceSafetyCard(app: SentinelApp) {
    var report by remember { mutableStateOf<JSONObject?>(null) }
    var busy by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var pwAnswer by remember { mutableStateOf("") }
    var ident by remember { mutableStateOf("") }
    var exAnswer by remember { mutableStateOf("") }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Device safety", fontWeight = FontWeight.Bold)
            Text(
                "Checks this phone for what scammers rely on: remote-access apps, apps from outside the store that can read your screen or codes, no screen lock, old updates and rooting. Only facts about the phone are read; nothing leaves it.",
                style = MaterialTheme.typography.bodySmall,
            )
            Button(onClick = {
                busy = true
                kotlin.concurrent.thread {
                    report = try { DeviceScan.scan(app) } catch (e: Exception) { JSONObject().put("error", e.message ?: "scan failed") }
                    busy = false
                }
            }, enabled = !busy, modifier = Modifier.testTag("shield-scan")) { Text(if (busy) "Scanning..." else "Scan this phone") }
            report?.let { r ->
                if (r.has("error")) {
                    Text("Could not scan: ${r.getString("error")}")
                    return@let
                }
                val level = r.getString("level")
                val color = when (level) { "protected" -> Color(0xFF1F7A3A); "check" -> Color(0xFF8A5A00); else -> Color(0xFFB42318) }
                val lead = if (r.getBoolean("scam_in_progress")) "Possible scam in progress. " else ""
                Text("$lead${HEAD[level]} Safety score ${r.getInt("score")} of 100.", color = color, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("shield-level"))
                val fs = r.getJSONArray("findings")
                for (i in 0 until fs.length()) {
                    val f = fs.getJSONObject(i)
                    Text(f.getString("title") + ".", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.bodyMedium)
                    Text(f.getString("why") + "\nWhat to do: " + f.getString("fix"), style = MaterialTheme.typography.bodySmall)
                }
                val nc = r.getJSONArray("not_checked")
                if (nc.length() > 0) Text("Could not check: " + (0 until nc.length()).joinToString(", ") { nc.getString(it) } + ".", style = MaterialTheme.typography.bodySmall)
            }
            Text("Has a password leaked?", fontWeight = FontWeight.Bold)
            Text(
                "Checks known data breaches without revealing the password: only the first 5 of 40 characters of a scrambled form of it are sent, through your Sentinel service, and the match is made on this phone.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(
                value = password, onValueChange = { password = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                label = { Text("Password to check") }, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            )
            Button(onClick = {
                val p = password
                password = ""
                pwAnswer = "Checking..."
                kotlin.concurrent.thread { pwAnswer = try { DeviceScan.passwordCheck(app, p) } catch (e: Exception) { "Could not check: ${e.message}" } }
            }, enabled = password.isNotEmpty()) { Text("Check password") }
            if (pwAnswer.isNotEmpty()) Text(pwAnswer, fontWeight = FontWeight.Bold)
            if (ReleaseSwitches.EXPOSURE_CHECK) {
                Text("Has my email or phone number leaked?", fontWeight = FontWeight.Bold)
                Text(
                    "Checks known data breaches without revealing it: only 6 of 64 characters of a scrambled form are sent, through your Sentinel service, and the match is made on this phone.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = ident, onValueChange = { ident = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text("Email address or phone number") },
                )
                Button(onClick = {
                    val v = ident.trim()
                    val kind = if (v.contains('@')) "email" else "phone"
                    exAnswer = "Checking..."
                    kotlin.concurrent.thread { exAnswer = try { DeviceScan.exposureCheckOf(app, kind, v) } catch (e: Exception) { "Could not check: ${e.message}" } }
                }, enabled = ident.isNotBlank()) { Text("Check me") }
                if (exAnswer.isNotEmpty()) Text(exAnswer, fontWeight = FontWeight.Bold)
            }
        }
    }
}
