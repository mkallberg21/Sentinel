package com.projectrobz.sentinel

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import kotlin.concurrent.thread
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Share-to-check: text or a link shared from any app is checked on the device. */
class ShareActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val shared = if (intent?.action == Intent.ACTION_SEND) intent.getStringExtra(Intent.EXTRA_TEXT) else null
        val verdict = shared?.takeIf { it.isNotBlank() }?.let { check(it) }
        // a shared link (Facebook and Instagram share "text" that is the link, sometimes
        // with a title around it) also gets Shop Check
        val link = shared?.split(Regex("\\s+"))?.firstOrNull { it.startsWith("http://") || it.startsWith("https://") }
        val app = SentinelApp.get(this)
        var shop by mutableStateOf<ShopCheck.Result?>(null)
        if (link != null) thread { ShopCheck.refresh(app); val r = ShopCheck.check(app, link); runOnUiThread { shop = r } }
        enableEdgeToEdge()
        setContent {
            MaterialTheme {
                Surface {
                    Column(Modifier.safeDrawingPadding().padding(24.dp)) {
                        shop?.takeIf { it.level != "ok" }?.let { s ->
                            Text(s.headline, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            s.why.forEach { Text("- $it") }
                            s.brandSite?.let { Text("The real store: $it", Modifier.padding(top = 4.dp)) }
                            var reported by remember { mutableStateOf<String?>(null) }
                            OutlinedButton(onClick = {
                                reported = "Reporting..."
                                thread { val m = ShopCheck.report(app, link!!); runOnUiThread { reported = m } }
                            }, enabled = reported == null, modifier = Modifier.padding(top = 8.dp)) { Text(reported ?: "Report this scam store") }
                        }
                        if (verdict == null) {
                            Text("Nothing to check")
                        } else {
                            Text(verdict.headline, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                            if (verdict.detail.isNotEmpty()) Text(verdict.detail, Modifier.padding(top = 8.dp))
                            Text(
                                if (verdict.erased) "Checked on this phone and erased from memory" else "Check not completed",
                                Modifier.padding(top = 12.dp),
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Button(onClick = { finish() }, Modifier.padding(top = 16.dp)) { Text("Done") }
                    }
                }
            }
        }
    }

    private fun check(text: String): Verdict? {
        val app = SentinelApp.get(this)
        return try {
            val v = if (Items.looksLikeLink(text)) {
                Verdict.fromAction(app.checkAction("open-link", text.trim(), nowSecs()))
            } else {
                Verdict.fromItem(app.receive(Items.message("sms", "", text), nowSecs()))
            }
            app.record("shared", v)
            v
        } catch (e: Exception) {
            null
        }
    }
}
