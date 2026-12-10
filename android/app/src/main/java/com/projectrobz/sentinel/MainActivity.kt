package com.projectrobz.sentinel

import android.Manifest
import android.app.role.RoleManager
import android.content.Intent
import android.widget.Toast
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.demoChecks
import uniffi.sentinel_ffi.erasureStatus

/** A guardian pairing link opened from outside (QR scan, message), waiting to be confirmed. */
val pendingGuardianLink = mutableStateOf<String?>(null)

class MainActivity : ComponentActivity() {
    private val screeningRole = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {}
    private val permissions = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {}

    private fun handleEnrollment(intent: Intent?) {
        val uri = intent?.data?.toString() ?: return
        if (uri.startsWith("sentinel-guardian:")) {
            intent.data = null
            pendingGuardianLink.value = uri
            return
        }
        if (!uri.startsWith("sentinel://enroll")) return
        val id = SentinelApp.get(this).enroll(uri)
        val msg = if (id != null) "Enrolled with $id: Sentinel can now confirm their calls and texts" else "That enrollment link was not accepted"
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        intent.data = null
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleEnrollment(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleEnrollment(intent)
        val app = SentinelApp.get(this)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    Home(
                        app,
                        onScreening = {
                            val rm = getSystemService(RoleManager::class.java)
                            screeningRole.launch(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
                        },
                        onPermissions = {
                            permissions.launch(arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.POST_NOTIFICATIONS))
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun Home(app: SentinelApp, onScreening: () -> Unit, onPermissions: () -> Unit) {
    var mode by remember { mutableStateOf("balanced") }
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<Verdict?>(null) }
    var demo by remember { mutableStateOf<String?>(null) }
    var shop by remember { mutableStateOf<ShopCheck.Result?>(null) }
    var relay by remember { mutableStateOf(ShopCheck.relay(app)) }
    var relayNote by remember { mutableStateOf("") }
    var oblivious by remember { mutableStateOf(ShopCheck.oblivious(app)) }
    val status = remember { JSONObject(erasureStatus()) }

    Column(Modifier.padding(16.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Sentinel", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
        Text("Checks calls, texts and links against the institutions they claim to be. Everything is checked on this phone and erased from memory before you are alerted.")

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp)) {
                val lock = status.getJSONObject("lock")
                Text("Protected memory", fontWeight = FontWeight.Bold)
                Text(if (lock.getBoolean("locked_in_ram")) "Locked in RAM (cannot be paged to storage)" else "Not locked: ${lock.getString("detail")}")
                Text("Processor: ${status.getString("arch")}")
                val r = JSONObject(app.engine.receipts())
                Text("Erasure receipts: ${r.getInt("verified")} of ${r.getInt("kept")} verified")
                Text("Enrolled with: ${if (app.enrolled.isEmpty()) "none" else app.enrolled.joinToString()}")
                Text(BeaconFetcher.lastResult, style = MaterialTheme.typography.bodySmall)
                Text("Sample registry (fictional institutions)", style = MaterialTheme.typography.bodySmall)
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (m in listOf("balanced", "fortress")) {
                FilterChip(selected = mode == m, onClick = { mode = m; app.engine.setMode(m) }, label = { Text(m.replaceFirstChar { it.uppercase() }) })
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onScreening) { Text("Screen my calls") }
            OutlinedButton(onClick = onPermissions) { Text("Warn on texts") }
        }

        Text("Check a message or link", fontWeight = FontWeight.Bold)
        OutlinedTextField(value = input, onValueChange = { input = it }, modifier = Modifier.fillMaxWidth(), minLines = 3)
        Button(onClick = {
            val text = input
            input = ""
            result = try {
                if (Items.looksLikeLink(text)) Verdict.fromAction(app.checkAction("open-link", text.trim(), nowSecs()))
                else Verdict.fromItem(app.receive(Items.message("sms", "", text), nowSecs()))
            } catch (e: Exception) {
                null
            }
            result?.let { app.record("checked", it) }
            shop = null
            if (Items.looksLikeLink(text)) {
                val url = if (text.trim().startsWith("www.")) "https://${text.trim()}" else text.trim()
                kotlin.concurrent.thread { val r = ShopCheck.check(app, url); shop = r }
            }
        }, enabled = input.isNotBlank()) { Text("Check") }
        shop?.takeIf { it.level != "ok" }?.let { s ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(s.headline, fontWeight = FontWeight.Bold)
                    s.why.forEach { Text("- $it") }
                    s.brandSite?.let { Text("The real store: $it") }
                }
            }
        }
        result?.let {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(it.headline, fontWeight = FontWeight.Bold)
                    if (it.detail.isNotEmpty()) Text(it.detail)
                }
            }
        }

        Text("Scam-store reports", fontWeight = FontWeight.Bold)
        Text("Reports go to this relay; a store is flagged for everyone once enough people report it. Share a store's link to Sentinel, or pick \"Check with Sentinel\" when a link opens, to check it.", style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = relay, onValueChange = { relay = it }, modifier = Modifier.weight(1f), singleLine = true, label = { Text("Relay address") })
            Button(onClick = {
                relayNote = if (ShopCheck.setRelay(app, relay)) "Saved" else "Use an https:// address"
                kotlin.concurrent.thread { ShopCheck.refresh(app) }
            }) { Text("Save") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(value = oblivious, onValueChange = { oblivious = it }, modifier = Modifier.weight(1f), singleLine = true, label = { Text("Privacy relay (optional)") })
            Button(onClick = {
                relayNote = if (ShopCheck.setOblivious(app, oblivious)) "Saved: the service will not see this phone's address" else "Use an https:// address"
            }) { Text("Save") }
        }
        if (relayNote.isNotEmpty()) Text(relayNote, style = MaterialTheme.typography.bodySmall)

        VerifyCallerCard(app)

        GuardianCard(app)

        Button(onClick = {
            val a = JSONArray(demoChecks())
            val failed = (0 until a.length()).map { a.getJSONObject(it) }.filter { !it.getBoolean("pass") }
            demo = "${a.length() - failed.size} of ${a.length()} checks passed on this device" +
                failed.joinToString("") { "\nFAIL ${it.getString("id")} ${it.getString("what")}" }
        }) { Text("Run the worked example") }
        demo?.let { Text(it) }

        Text("Recent (labels only, nothing from the message is kept)", fontWeight = FontWeight.Bold)
        for (e in app.history.reversed().take(20)) {
            Text("${e.channel}: ${e.verdict.headline}", style = MaterialTheme.typography.bodySmall)
        }
    }
}
