package com.projectrobz.sentinel

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject

/**
 * Panic help: for a call happening right now. Tells the member to hang up and offers the
 * verified number of each institution from the signed registry (enrolled ones first). Tapping
 * a number opens the dialer with it filled in; Sentinel places no call itself and needs no
 * phone permission for this.
 */
@Composable
fun PanicCard(app: SentinelApp) {
    var open by remember { mutableStateOf(false) }
    val context = LocalContext.current
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { open = !open },
                modifier = Modifier.fillMaxWidth().testTag("panic"),
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
            ) { Text("On a call you are not sure about?") }
            if (open) {
                Text("Hang up now. Your bank will never mind you calling back.", fontWeight = FontWeight.Bold, modifier = Modifier.testTag("panic-hang-up"))
                Text("Call the number you know is real:", style = MaterialTheme.typography.bodySmall)
                val routes = remember { JSONArray(app.engine.panicRoutes()) }
                for (i in 0 until routes.length()) {
                    val r = routes.getJSONObject(i)
                    if (!r.getBoolean("enrolled") && i >= 3) continue
                    val phone = r.getString("phone")
                    OutlinedButton(
                        onClick = { context.startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + phone.filter { it.isDigit() || it == '+' }))) },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("${r.getString("name")}: $phone") }
                }
                Text("Never move money to keep it safe, and never read out a code that was texted to you.", style = MaterialTheme.typography.bodySmall)
                if (app.enrolled.isNotEmpty()) {
                    Text("Already paid, shared a code or let someone into your phone?", fontWeight = FontWeight.Bold)
                    var told by remember { mutableStateOf("") }
                    for (id in app.enrolled) {
                        OutlinedButton(
                            onClick = {
                                told = "Sending..."
                                kotlin.concurrent.thread { told = MemberAlerts.send(app, id, "think-scammed") }
                            },
                            modifier = Modifier.fillMaxWidth().testTag("scammed-$id"),
                        ) { Text("I think I've been scammed: tell ${MemberAlerts.nameOf(app, id)}") }
                    }
                    if (told.isNotEmpty()) Text(told, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

/**
 * Two-way safe code: the caller says they are from an institution the member enrolled with.
 * The member asks for the code on the agent's screen and types it here. Sentinel never shows
 * a code of its own, so there is nothing a scammer can ask the member to read out.
 */
@Composable
fun SafeCodeCard(app: SentinelApp) {
    var chosen by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var answer by remember { mutableStateOf("") }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Safe code", fontWeight = FontWeight.Bold)
            if (app.enrolled.isEmpty()) {
                Text("When your bank or credit union sets you up, ask the caller for the safe code on their screen and type it here.", style = MaterialTheme.typography.bodySmall)
                return@Column
            }
            Text("Ask the caller to read the safe code on their screen. Type it here; never read a code out yourself.", style = MaterialTheme.typography.bodySmall)
            val names = remember(app.enrolled.size) {
                val all = JSONArray(app.engine.institutions())
                (0 until all.length()).map { all.getJSONObject(it) }.associate { it.getString("id") to it.getString("name") }
            }
            if (chosen !in app.enrolled) chosen = app.enrolled.first()
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (id in app.enrolled) {
                    FilterChip(selected = chosen == id, onClick = { chosen = id; answer = "" }, label = { Text(names[id] ?: id) })
                }
            }
            OutlinedTextField(
                value = code,
                onValueChange = { v -> code = v.filter { it.isDigit() }.take(6); answer = "" },
                modifier = Modifier.fillMaxWidth().testTag("safe-code-input"),
                singleLine = true,
                label = { Text("6-digit code the caller reads out") },
            )
            Button(onClick = {
                val inst = chosen
                val c = code
                answer = "Checking..."
                kotlin.concurrent.thread {
                    answer = try {
                        // fresh beacons first: an emergency stop notice arrives the same way
                        BeaconFetcher.fetchAll(app)
                        JSONObject(app.engine.checkSafeCode(inst, c, nowSecs())).getString("headline")
                    } catch (e: Exception) {
                        "Could not check: ${e.message}"
                    }
                    app.saveState()
                }
            }, enabled = code.length == 6, modifier = Modifier.testTag("safe-code-check")) { Text("Check code") }
            if (answer.isNotEmpty()) Text(answer, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("safe-code-answer"))
            var asked by remember { mutableStateOf("") }
            OutlinedButton(onClick = {
                val inst = chosen
                asked = "Sending..."
                kotlin.concurrent.thread { asked = MemberAlerts.send(app, inst, "is-this-you") }
            }, modifier = Modifier.testTag("ask-is-this-you")) { Text("Ask ${names[chosen] ?: chosen}'s fraud team: is this really you?") }
            if (asked.isNotEmpty()) Text(asked, fontWeight = FontWeight.Bold)
        }
    }
}

/**
 * Caller verification (docs/CALLER-VERIFICATION.md): the member called their institution and
 * the agent reads six digits; the member enters them here and confirms with the biometric or
 * PIN. "They called me" is for a caller who says they are the institution and asks for a code:
 * the institution is told, and the member is told to hang up.
 */
@Composable
fun CallerVerificationCard(app: SentinelApp) {
    if (app.enrolled.isEmpty()) return
    val context = androidx.compose.ui.platform.LocalContext.current
    var chosen by remember { mutableStateOf(app.enrolled.first()) }
    var code by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("You called your bank or credit union", fontWeight = FontWeight.Bold)
            Text(
                "If the agent reads you a six-digit code to confirm it is you, type it here. " +
                    "If someone called YOU and asked you to enter a code, choose \"They called me\".",
                style = MaterialTheme.typography.bodySmall,
            )
            if (!CallerVerification.canUse(app)) {
                Text("Set a screen lock on this phone to use this.", style = MaterialTheme.typography.bodySmall)
                return@Column
            }
            if (chosen !in app.enrolled) chosen = app.enrolled.first()
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (id in app.enrolled) {
                    FilterChip(selected = chosen == id, onClick = { chosen = id; result = "" }, label = { Text(MemberAlerts.nameOf(app, id)) })
                }
            }
            OutlinedTextField(
                value = code,
                onValueChange = { v -> code = v.filter { it.isDigit() }.take(6); result = "" },
                modifier = Modifier.fillMaxWidth().testTag("caller-verify-input"),
                singleLine = true,
                label = { Text("6-digit code the agent reads to you") },
            )
            val send = { decision: String ->
                val activity = context as? android.app.Activity
                if (activity != null) {
                    result = "Waiting..."
                    CallerVerification.confirmAndAnswer(activity, app, chosen, code, decision) { result = it }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { send("approve") }, enabled = code.length == 6, modifier = Modifier.testTag("caller-verify-approve")) { Text("It's me") }
                OutlinedButton(onClick = { send("deny") }, enabled = code.length == 6) { Text("Not me") }
                OutlinedButton(onClick = { send("they-called-me") }, enabled = code.length == 6, modifier = Modifier.testTag("caller-verify-they-called")) { Text("They called me") }
            }
            if (result.isNotEmpty()) Text(result, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("caller-verify-result"))
        }
    }
}
