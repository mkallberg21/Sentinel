package com.projectrobz.sentinel

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * Change order 5: credit monitoring and data broker removal by referral. The member signs up
 * with the partner directly; Sentinel opens the partner's page and passes nothing (no
 * identifier, no referral code tied to the member). Sentinel never receives or stores a
 * Social Security number, credit file or bank login. Hidden until a partner is signed.
 */
object CreditPartner {
    /** Set when Project ROBZ signs a partner agreement (docs/CHANGE-ORDERS.md). */
    const val NAME = ""
    const val URL = ""

    val available: Boolean get() = NAME.isNotEmpty() && URL.startsWith("https://")

    /** The page to open, exactly as configured: nothing about the member is added. */
    fun intent(): Intent = Intent(Intent.ACTION_VIEW, Uri.parse(URL))
}

@Composable
fun CreditPartnerCard() {
    if (!CreditPartner.available) return
    val c = LocalContext.current
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Credit monitoring and data removal", fontWeight = FontWeight.Bold)
            Text(
                "Offered by ${CreditPartner.NAME}, a separate company. You sign up with them directly; Sentinel does not see or keep your Social Security number, credit report or bank logins.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(onClick = { c.startActivity(CreditPartner.intent()) }) { Text("Open ${CreditPartner.NAME}") }
        }
    }
}
