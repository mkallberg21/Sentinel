package com.projectrobz.sentinel

import android.Manifest
import android.app.role.RoleManager
import android.content.Intent
import android.widget.Toast
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.TextButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) DnsGuardService.start(this)
    }

    fun linkGuard(on: Boolean) {
        if (!on) return DnsGuardService.stop(this)
        val ask = DnsGuardService.prepare(this)
        if (ask != null) vpnConsent.launch(ask) else DnsGuardService.start(this)
    }

    private val scanner = registerForActivityResult(com.journeyapps.barcodescanner.ScanContract()) { r -> scanned(r.contents) }

    fun scanQr() {
        scanner.launch(
            com.journeyapps.barcodescanner.ScanOptions()
                .setDesiredBarcodeFormats(com.journeyapps.barcodescanner.ScanOptions.QR_CODE)
                .setPrompt("Point at a QR code. Sentinel checks it before anything opens.")
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    private fun scanned(raw: String?) {
        when (QrScan.classify(raw)) {
            QrScan.Kind.ENROLL, QrScan.Kind.GUARDIAN -> handleEnrollment(Intent(Intent.ACTION_VIEW, Uri.parse(raw!!.trim())))
            QrScan.Kind.LINK -> startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(QrScan.link(raw!!))).setClass(this, LinkCheckActivity::class.java),
            )
            QrScan.Kind.TEXT -> {
                val v = runCatching { Verdict.fromItem(SentinelApp.get(this).receive(Items.message("sms", "", raw!!), nowSecs())) }.getOrNull()
                Toast.makeText(this, v?.headline ?: "Could not check that code", Toast.LENGTH_LONG).show()
            }
            QrScan.Kind.EMPTY -> {}
        }
    }

    private fun handleEnrollment(intent: Intent?) {
        val uri = intent?.data?.toString() ?: return
        if (uri.startsWith("sentinel-guardian:")) {
            intent.data = null
            pendingGuardianLink.value = uri
            return
        }
        if (!uri.startsWith("sentinel://enroll")) return
        val id = SentinelApp.get(this).enrollFromLink(uri)
        val msg = if (id != null) "Enrolled with $id: Sentinel can now confirm their calls and texts"
        else "That enrollment link was not accepted. Enroll only from your bank or credit union's own app or online banking"
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
        intent.data = null
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleEnrollment(intent)
    }

    /** Android 15+: whether this app's screen is being recorded or shared (device safety). */
    private val screenRecording = java.util.function.Consumer<Int> { state ->
        DeviceScan.screenShared = state == android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE
    }

    override fun onStart() {
        super.onStart()
        if (android.os.Build.VERSION.SDK_INT >= 35) {
            val now = windowManager.addScreenRecordingCallback(mainExecutor, screenRecording)
            DeviceScan.screenShared = now == android.view.WindowManager.SCREEN_RECORDING_STATE_VISIBLE
        }
    }

    override fun onStop() {
        if (android.os.Build.VERSION.SDK_INT >= 35) windowManager.removeScreenRecordingCallback(screenRecording)
        super.onStop()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleEnrollment(intent)
        val app = SentinelApp.get(this)
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    Box(Modifier.safeDrawingPadding()) {
                    Home(
                        app,
                        onScreening = {
                            val rm = getSystemService(RoleManager::class.java)
                            if (rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) {
                                screeningRole.launch(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
                            }
                        },
                        onScan = { scanQr() },
                        onLinkGuard = { linkGuard(it) },
                        onPermissions = {
                            permissions.launch(arrayOf(Manifest.permission.RECEIVE_SMS, Manifest.permission.POST_NOTIFICATIONS))
                        },
                        onNotices = { NoticesActivity.open(this@MainActivity) },
                    )
                    }
                }
            }
        }
    }
}

@Composable
private fun Home(
    app: SentinelApp,
    onScreening: () -> Unit,
    onScan: () -> Unit,
    onLinkGuard: (Boolean) -> Unit,
    onPermissions: () -> Unit,
    onNotices: () -> Unit,
) {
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

        RegistryNoticeCard(app)

        UpdateNoticeCard(app)

        PanicCard(app)

        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp)) {
                val lock = status.getJSONObject("lock")
                Text("Protected memory", fontWeight = FontWeight.Bold)
                Text(if (lock.getBoolean("locked_in_ram")) "Locked in RAM (cannot be paged to storage)" else "Not locked: ${lock.getString("detail")}")
                Text("Processor: ${status.getString("arch")}")
                val r = JSONObject(app.engine.receipts())
                Text("Erasure receipts: ${r.getInt("verified")} of ${r.getInt("kept")} verified")
                Text("Enrolled with: ${if (app.enrolled.isEmpty()) "none" else app.enrolled.joinToString()}")
                for (id in app.enrolled.toList()) {
                    TextButton(onClick = { app.unenroll(id) }) { Text("Unenroll from $id") }
                }
                Text(BeaconFetcher.lastResult, style = MaterialTheme.typography.bodySmall)
                Text(ManagedConfig.status, style = MaterialTheme.typography.bodySmall)
                Text("Sample registry (fictional institutions)", style = MaterialTheme.typography.bodySmall)
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (m in listOf("balanced", "fortress")) {
                FilterChip(selected = mode == m, onClick = { mode = m; app.engine.setMode(m) }, label = { Text(m.replaceFirstChar { it.uppercase() }) })
            }
        }

        if (ReleaseSwitches.SILENCE_REPORTED_CALLS) {
            var silence by remember { mutableStateOf(CallOptions.silenceReported(app)) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Column(Modifier.weight(1f)) {
                    Text("Silence reported scam numbers", fontWeight = FontWeight.SemiBold)
                    Text(
                        "Calls from numbers many Sentinel users reported as scams ring silently. They still appear in your call log and can leave voicemail. Your bank's verified number is never silenced.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Switch(checked = silence, onCheckedChange = { silence = it; CallOptions.setSilenceReported(app, it) })
            }
        }

        var disclose by remember { mutableStateOf<Disclosure?>(null) }
        var guardOn by remember { mutableStateOf(DnsGuardService.active) }
        disclose?.let { d ->
            DisclosureDialog(d, onAgree = {
                disclose = null
                if (d == Disclosure.TEXTS) {
                    onPermissions()
                } else {
                    guardOn = true
                    onLinkGuard(true)
                }
            }, onDismiss = { disclose = null })
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onScreening) { Text("Screen my calls") }
            OutlinedButton(onClick = { disclose = Disclosure.TEXTS }) { Text("Warn on texts") }
        }
        Button(onClick = onScan) { Text("Scan a QR code") }
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            androidx.compose.material3.Switch(checked = guardOn, onCheckedChange = {
                if (it) {
                    disclose = Disclosure.LINK_GUARD
                } else {
                    guardOn = false
                    onLinkGuard(false)
                }
            })
            Text("  Link Guard in every app (stops scam and lookalike sites; only site names are checked, on this phone)")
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

        DeviceSafetyCard(app)

        AccountCheckCard(app)

        InboxCheckCard(app)

        CreditPartnerCard()

        VerifyCallerCard(app)
        ReportSenderCard(app)

        SafeCodeCard(app)
        CallerVerificationCard(app)

        CallerChallengeCard(app)

        if (ReleaseSwitches.POST_CALL_REVIEW) PostCallReviewCard(app)

        GuardianCard(app)

        WeeklyReportCard(app)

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

        SupportDetailsCard(app)

        TextButton(onClick = onNotices) { Text("Open-source licences") }
    }
}
