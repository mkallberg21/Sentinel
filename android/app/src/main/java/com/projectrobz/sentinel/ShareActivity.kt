package com.projectrobz.sentinel

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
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
        setContent {
            MaterialTheme {
                Surface {
                    Column(Modifier.padding(24.dp)) {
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
                Verdict.fromAction(app.engine.checkAction(Items.action("open-link", text.trim()), nowSecs()))
            } else {
                Verdict.fromItem(app.engine.receive(Items.message("sms", "", text), nowSecs()))
            }
            app.record("shared", v)
            v
        } catch (e: Exception) {
            null
        }
    }
}
