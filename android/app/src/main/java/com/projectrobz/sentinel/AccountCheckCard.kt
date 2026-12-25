package com.projectrobz.sentinel

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject
import uniffi.sentinel_ffi.accountCheckReport

/**
 * Account security check (change order 4): the member answers a short checklist about
 * their bank and email settings. Nothing is read from those accounts and nothing leaves
 * the phone; answers are kept in this app's private storage only.
 */
object AccountCheck {
    private fun prefs(c: Context) = c.getSharedPreferences("account-check", Context.MODE_PRIVATE)

    fun answers(c: Context): JSONObject =
        prefs(c).getString("answers", null)?.let { runCatching { JSONObject(it) }.getOrNull() }
            ?: JSONObject().put("format", 1).put("answers", JSONObject())

    fun answer(c: Context, id: String, value: String): JSONObject {
        val a = answers(c)
        a.getJSONObject("answers").put(id, value)
        prefs(c).edit().putString("answers", a.toString()).apply()
        return a
    }

    fun clear(c: Context) = prefs(c).edit().remove("answers").apply()

    fun report(c: Context): JSONObject = JSONObject(accountCheckReport(answers(c).toString()))
}

private val CHOICES = listOf("yes" to "Yes", "no" to "No", "not-sure" to "Not sure")

@Composable
fun AccountCheckCard(app: SentinelApp) {
    var report by remember { mutableStateOf(runCatching { AccountCheck.report(app) }.getOrNull()) }
    var open by remember { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Account security check", fontWeight = FontWeight.Bold)
            Text(
                "A few questions about your bank and email settings, the ones that stop scammers taking over an account. You answer; nothing is read from your accounts and your answers stay on this phone.",
                style = MaterialTheme.typography.bodySmall,
            )
            val r = report
            if (r == null) {
                Text("Could not load the checklist.")
                return@Column
            }
            val color = when {
                r.getInt("urgent") > 0 -> Color(0xFFB42318)
                r.getInt("done") == r.getInt("total") -> Color(0xFF1F7A3A)
                else -> Color(0xFF8A5A00)
            }
            Text(r.getString("summary"), color = color, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("account-summary"))
            TextButton(onClick = { open = !open }, modifier = Modifier.testTag("account-open")) {
                Text(if (open) "Hide questions" else if (r.getInt("unanswered") == r.getInt("total")) "Start" else "Review answers")
            }
            if (!open) return@Column
            val lines = r.getJSONArray("lines")
            val given = AccountCheck.answers(app).getJSONObject("answers")
            for (i in 0 until lines.length()) {
                val l = lines.getJSONObject(i)
                val id = l.getString("id")
                Text(l.getString("question"), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for ((value, label) in CHOICES) {
                        FilterChip(
                            selected = given.optString(id) == value,
                            onClick = {
                                AccountCheck.answer(app, id, value)
                                report = runCatching { AccountCheck.report(app) }.getOrNull()
                            },
                            label = { Text(label) },
                            modifier = Modifier.testTag("account-$id-$value"),
                        )
                    }
                }
                if (l.has("fix") && l.getString("status") == "to-do") {
                    Text(l.getString("why") + "\nWhat to do: " + l.getString("fix"), style = MaterialTheme.typography.bodySmall)
                }
            }
            TextButton(onClick = { AccountCheck.clear(app); report = runCatching { AccountCheck.report(app) }.getOrNull() }) {
                Text("Clear my answers")
            }
        }
    }
}
