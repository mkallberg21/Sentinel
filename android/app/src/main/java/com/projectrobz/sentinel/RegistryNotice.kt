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

/**
 * Shown when the signed registry names a minimum Android build above this one
 * (docs/REGISTRY-RELEASES.md, "Minimum app versions"). Protection keeps running; the member
 * is asked to update from the store. The same words are used on the desktop and iPhone.
 */
object UpdateNotice {
    const val TITLE = "Please update Sentinel"
    const val TEXT = "This version of Sentinel is out of date. Checks still run, but some protections " +
        "need the newest version. Update Sentinel from the Play Store."

    fun build(c: android.content.Context): ULong =
        c.packageManager.getPackageInfo(c.packageName, 0).longVersionCode.toULong()

    fun text(engine: SentinelEngine, build: ULong): String? = if (engine.updateRequired("android", build)) TEXT else null
}

@Composable
fun UpdateNoticeCard(app: SentinelApp) {
    val text = UpdateNotice.text(app.engine, UpdateNotice.build(app)) ?: return
    Card(
        Modifier.fillMaxWidth().testTag("update-notice"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
            Text(UpdateNotice.TITLE, fontWeight = FontWeight.Bold)
            Text(text)
        }
    }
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
