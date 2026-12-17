package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Shown while the institution registry has expired and no newer one could be downloaded
 * (docs/RESILIENCE.md). Protection keeps running; nothing is shown as verified until a
 * newer list arrives. The same words are used on the desktop.
 */
object RegistryNotice {
    const val TITLE = "Institution list out of date"
    const val TEXT = "Sentinel's list of institutions is out of date. Scam checks still run, but no call, " +
        "text or email can be shown as verified until a newer list downloads. Connect to the " +
        "internet and open Sentinel to update it."

    fun text(engine: SentinelEngine, now: ULong): String? = if (engine.registryExpired(now)) TEXT else null
}

@Composable
fun RegistryNoticeCard(app: SentinelApp) {
    val text = RegistryNotice.text(app.engine, nowSecs()) ?: return
    Card(
        Modifier.fillMaxWidth().testTag("registry-notice"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(RegistryNotice.TITLE, fontWeight = FontWeight.Bold)
            Text(text)
        }
    }
}
