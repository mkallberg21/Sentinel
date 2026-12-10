package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * Verify caller: for a call that was not screened (another phone, a call already
 * answered) the user asks whether the institution really called. Calls Sentinel screens
 * are checked automatically at ring time.
 */
@Composable
fun VerifyCallerCard(app: SentinelApp) {
    var number by remember { mutableStateOf("") }
    var claimed by remember { mutableStateOf("") }
    var answer by remember { mutableStateOf("") }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Verify caller", fontWeight = FontWeight.Bold)
            Text("Someone says they are calling from your bank? Sentinel asks the bank's own record whether it called you.", style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(value = number, onValueChange = { number = it }, modifier = Modifier.fillMaxWidth(), singleLine = true, label = { Text("Number that called") })
            OutlinedTextField(value = claimed, onValueChange = { claimed = it }, modifier = Modifier.fillMaxWidth(), singleLine = true, label = { Text("Who they said they were (optional)") })
            Button(onClick = {
                val n = number
                val c = claimed
                answer = "Checking..."
                kotlin.concurrent.thread {
                    answer = try {
                        app.verifyCaller(n, c).getString("headline")
                    } catch (e: Exception) {
                        "Could not check: ${e.message}"
                    }
                }
            }, enabled = number.count { it.isDigit() } >= 5) { Text("Verify") }
            if (answer.isNotEmpty()) Text(answer, fontWeight = FontWeight.Bold)
            var reported by remember { mutableStateOf<String?>(null) }
            androidx.compose.material3.OutlinedButton(onClick = {
                val n = number
                reported = "Reporting..."
                kotlin.concurrent.thread { val m = ShopCheck.reportNumber(app, n); reported = m }
            }, enabled = number.count { it.isDigit() } >= 7 && reported == null) { Text(reported ?: "Report this number as a scam") }
        }
    }
}
