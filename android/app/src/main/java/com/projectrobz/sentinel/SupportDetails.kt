package com.projectrobz.sentinel

import android.Manifest
import android.app.role.RoleManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.font.FontWeight
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import org.json.JSONObject

/**
 * "Copy support details" (docs/SUPPORT.md): the shared core builds a closed list of facts
 * (app version, mode, institution list release, linked institutions, on/off settings); the
 * person sees all of it before copying, and the app sends nothing.
 */
object SupportDetails {
    /** On/off states support most often needs. Names only from this list. */
    fun settings(ctx: Context): Map<String, Boolean> {
        val rm = ctx.getSystemService(RoleManager::class.java)
        fun granted(p: String) = ctx.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED
        return mapOf(
            "call_screening" to (rm?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true),
            "text_checks" to granted(Manifest.permission.RECEIVE_SMS),
            "notifications" to granted(Manifest.permission.POST_NOTIFICATIONS),
        )
    }

    fun text(app: SentinelApp): String {
        val version = app.packageManager.getPackageInfo(app.packageName, 0).versionName ?: "unknown"
        val s = JSONObject(settings(app) as Map<*, *>).toString()
        return app.engine.supportDetails(version, "android", s, System.currentTimeMillis() / 1000)
    }
}

@Composable
fun SupportDetailsCard(app: SentinelApp) {
    val ctx = LocalContext.current
    var shown by remember { mutableStateOf<String?>(null) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text("Getting help", fontWeight = FontWeight.Bold)
            Text(
                "Sentinel support will never ask for a code, a password or your messages. " +
                    "If they ask for details, copy these: you see everything before it is copied.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(onClick = { shown = runCatching { SupportDetails.text(app) }.getOrElse { "Could not read the details: ${it.message}" } }) {
                Text("Show support details")
            }
        }
    }
    shown?.let { details ->
        AlertDialog(
            onDismissRequest = { shown = null },
            title = { Text("Support details") },
            text = { Text(details, style = MaterialTheme.typography.bodySmall) },
            confirmButton = {
                TextButton(onClick = {
                    val cm = ctx.getSystemService(ClipboardManager::class.java)
                    cm.setPrimaryClip(ClipData.newPlainText("Sentinel support details", details))
                    shown = null
                }) { Text("Copy") }
            },
            dismissButton = { TextButton(onClick = { shown = null }) { Text("Cancel") } },
        )
    }
}
