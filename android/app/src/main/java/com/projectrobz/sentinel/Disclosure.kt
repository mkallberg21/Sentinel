package com.projectrobz.sentinel

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/**
 * Google Play "prominent disclosure": shown in the app, before Android's own permission
 * prompt or settings screen, for each feature that reads sensitive data. It says what is
 * read, what it is used for and what (nothing) is shared. Only "Agree" goes on to the
 * prompt; dismissing or "Not now" does nothing.
 */
enum class Disclosure(val title: String, val reads: String, val use: String, val shared: String, val agree: String) {
    TEXTS(
        "Warn on texts",
        "Sentinel reads each text message you receive, including who sent it and what it says.",
        "Each text is checked on this phone against the banks, agencies and companies it claims to be from, " +
            "so Sentinel can warn you about impersonation scams. The text is erased from memory once it is checked. " +
            "Sentinel keeps only a label (for example \"text: likely scam\") and a weekly count.",
        "Message text, phone numbers and contacts never leave this phone and are not shared with anyone.",
        "Agree and allow texts",
    ),
    CHAT_APPS(
        "Check my chat apps",
        "Sentinel reads the notifications shown by chat and social apps (such as WhatsApp, Messenger, Instagram, " +
            "Telegram, Signal and dating apps), including the sender's name and the message preview.",
        "Each message preview is checked on this phone for impersonation scams so Sentinel can warn you. " +
            "It is erased from memory once it is checked. Sentinel does not read, dismiss or reply to notifications " +
            "from any other apps.",
        "Message previews, names and numbers never leave this phone and are not shared with anyone.",
        "Agree and open settings",
    ),
    LINK_GUARD(
        "Link Guard",
        "Link Guard uses Android's VPN feature to see the names of the websites apps on this phone look up " +
            "(for example \"example.com\"), not the pages, what you type, or any other traffic.",
        "Each site name is checked on this phone against known scam and lookalike sites, and Sentinel stops the ones " +
            "that are. Every other lookup goes to your usual internet provider's lookup service, as it would without " +
            "Sentinel. The VPN ends on this phone: no traffic is sent to a Sentinel server.",
        "Site names are not stored, sold or shared. Sentinel keeps only a weekly count of sites it stopped.",
        "Agree and turn on",
    ),
}

@Composable
fun DisclosureDialog(d: Disclosure, onAgree: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(d.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("What Sentinel reads", fontWeight = FontWeight.Bold)
                Text(d.reads)
                Text("Why", fontWeight = FontWeight.Bold)
                Text(d.use)
                Text("What is shared", fontWeight = FontWeight.Bold)
                Text(d.shared)
                Text("You can turn this off at any time in Sentinel or in Android settings.")
            }
        },
        confirmButton = { TextButton(onClick = onAgree) { Text(d.agree) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Not now") } },
    )
}
