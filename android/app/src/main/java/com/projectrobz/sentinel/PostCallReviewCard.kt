package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.json.JSONObject

private val QUESTIONS = listOf(
    "money" to "Were you asked to move, send or pay money?",
    "code" to "Were you asked to read out or share a code?",
    "secret" to "Were you told to keep the call secret or not to hang up?",
)

/**
 * Change order 9: review a call after it has ended. The member taps three yes or no
 * answers; there is no audio, no transcript and nothing during the call. The answers join
 * the scam chain, so a follow-up text or payment from the same scam is linked. Hidden while
 * [ReleaseSwitches.POST_CALL_REVIEW] is off (legal review first).
 */
@Composable
fun PostCallReviewCard(app: SentinelApp) {
    var number by remember { mutableStateOf("") }
    val answers = remember { mutableStateOf(mapOf("money" to false, "code" to false, "secret" to false)) }
    var result by remember { mutableStateOf<JSONObject?>(null) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Review a call", fontWeight = FontWeight.Bold)
            Text(
                "After a call that worried you, answer three questions. Sentinel never listens to calls; only your answers are used, and they stay on this phone.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(value = number, onValueChange = { number = it }, label = { Text("The number that called") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            for ((id, q) in QUESTIONS) {
                Text(q, style = MaterialTheme.typography.bodyMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for ((v, label) in listOf(true to "Yes", false to "No")) {
                        FilterChip(selected = answers.value[id] == v, onClick = { answers.value = answers.value + (id to v) }, label = { Text(label) })
                    }
                }
            }
            Button(onClick = {
                val body = JSONObject(answers.value.mapValues { it.value }).toString()
                result = runCatching { JSONObject(app.engine.postCallReview(number, body, nowSecs())) }
                    .getOrElse { JSONObject().put("error", it.message ?: "could not review") }
            }, enabled = number.isNotBlank()) { Text("Review") }
            result?.let { r ->
                if (r.has("error")) { Text("Could not review: ${r.getString("error")}"); return@let }
                val concern = r.getBoolean("concern")
                Text(
                    if (concern) "This call shows signs of a scam." else "No signs of a scam in your answers.",
                    color = if (concern) Color(0xFFB42318) else Color(0xFF1F7A3A), fontWeight = FontWeight.Bold,
                )
                Text(r.getString("advice"), style = MaterialTheme.typography.bodySmall)
                r.optJSONObject("safe_route")?.let { s ->
                    Text("Real number for ${r.optString("institution")}: ${s.optString("phone")}", fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
