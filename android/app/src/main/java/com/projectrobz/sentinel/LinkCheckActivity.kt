package com.projectrobz.sentinel

import android.content.ComponentName
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlin.concurrent.thread

/**
 * "Open with Sentinel": Sentinel can be picked as the app that opens web links (for
 * example from Facebook's or Instagram's "Open in external browser"). The link is checked
 * first; a safe link goes straight on to the user's browser, a scam store or impostor is
 * shown with the reasons and the real site instead.
 */
class LinkCheckActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent?.data?.toString()?.takeIf { it.startsWith("http://") || it.startsWith("https://") }
        if (url == null) {
            finish()
            return
        }
        val app = SentinelApp.get(this)
        var state by mutableStateOf<Pair<ShopCheck.Result?, Verdict?>?>(null)
        thread {
            ShopCheck.refresh(app)
            val shop = ShopCheck.check(app, url)
            val link = try {
                Verdict.fromAction(app.checkAction("open-link", url, nowSecs()))
            } catch (e: Exception) {
                null
            }
            link?.let { app.record("link", it) }
            val linkBad = link != null && link.decision != "allow" && link.decision != "deliver" && link.decision != "deliver-verified"
            if ((shop == null || shop.level == "ok") && !linkBad) {
                runOnUiThread { openInBrowser(url) }
            } else {
                runOnUiThread { state = shop to link }
            }
        }
        enableEdgeToEdge()
        setContent {
            MaterialTheme {
                Surface {
                    Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        val s = state
                        if (s == null) {
                            Text("Checking the link...")
                        } else {
                            val (shop, link) = s
                            val headline = if (shop != null && shop.level != "ok") shop.headline else link?.headline ?: "Be careful"
                            Text(headline, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            shop?.why?.forEach { Text("- $it") }
                            link?.detail?.takeIf { it.isNotEmpty() }?.let { Text(it) }
                            shop?.brandSite?.let { site ->
                                Button(onClick = { openInBrowser(site) }) { Text("Go to the real store") }
                            }
                            if (shop != null && shop.level != "ok") {
                                var reported by remember { mutableStateOf<String?>(null) }
                                OutlinedButton(onClick = {
                                    reported = "Reporting..."
                                    thread { val m = ShopCheck.report(app, url); runOnUiThread { reported = m } }
                                }, enabled = reported == null) { Text(reported ?: "Report this scam store") }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = { finish() }) { Text("Go back") }
                                OutlinedButton(onClick = { openInBrowser(url) }) { Text("Open anyway") }
                            }
                            Text("If you paid, call your card issuer and report it at reportfraud.ftc.gov.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }

    /** Hand the link to a real browser, never back to Sentinel. */
    private fun openInBrowser(url: String) {
        val view = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE)
        val chooser = Intent.createChooser(view, null)
            .putExtra(Intent.EXTRA_EXCLUDE_COMPONENTS, arrayOf(ComponentName(this, LinkCheckActivity::class.java)))
        startActivity(chooser)
        finish()
    }
}
