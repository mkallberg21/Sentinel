package com.projectrobz.sentinel

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.net.InetSocketAddress
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.MailConnection
import uniffi.sentinel_ffi.SentinelException

/**
 * Inbox Check on Android (change order 2): the newest messages of an IMAP inbox, read-only,
 * checked on this phone. The app opens the TLS connection with Android's own TLS (host name
 * checked); the IMAP protocol, parsing and checks run in the shared core, as on desktop and
 * iPhone. Runs only when the member taps Check inbox: no background service or polling.
 * The password is kept in [SecureStore] (Android Keystore). Outlook and Gmail need sign-in
 * with Microsoft or Google (client ids and, for Gmail, Google's security assessment: GAP);
 * this card covers IMAP accounts with an app password.
 */
object InboxCheck {
    private fun prefs(c: Context) = c.getSharedPreferences("inbox-check", Context.MODE_PRIVATE)
    private const val SECRET = "inbox-check-password"

    fun host(c: Context): String = prefs(c).getString("host", "") ?: ""
    fun user(c: Context): String = prefs(c).getString("user", "") ?: ""
    fun hasPassword(c: Context): Boolean = SecureStore.stored(c, SECRET) != null

    fun save(c: Context, host: String, user: String, password: String?) {
        prefs(c).edit().putString("host", host.trim()).putString("user", user.trim()).apply()
        if (password != null) SecureStore.put(c, SECRET, password)
    }

    fun forget(c: Context) {
        prefs(c).edit().clear().apply()
        SecureStore.put(c, SECRET, null)
    }

    /** A TLS socket from Android's default factory, with host name verification on. */
    class Tls(host: String, port: Int) : MailConnection {
        private val s: SSLSocket = (SSLSocketFactory.getDefault().createSocket() as SSLSocket).apply {
            soTimeout = 60_000
            connect(InetSocketAddress(host, port), 20_000)
            sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            startHandshake()
        }
        private val input = s.inputStream
        private val output = s.outputStream

        override fun read(max: UInt): ByteArray = try {
            val buf = ByteArray(max.toInt().coerceIn(1, 65_536))
            val n = input.read(buf)
            if (n <= 0) ByteArray(0) else buf.copyOf(n).also { buf.fill(0) }
        } catch (e: Exception) {
            throw SentinelException.BadInput(e.message ?: "read failed")
        }

        override fun write(data: ByteArray) = try {
            output.write(data); output.flush()
        } catch (e: Exception) {
            throw SentinelException.BadInput(e.message ?: "write failed")
        }

        fun close() = runCatching { s.close() }
    }

    /** Check the newest messages. Off the main thread. */
    fun scan(app: SentinelApp, limit: Int = 20): JSONArray {
        val host = host(app)
        val password = SecureStore.get(app, SECRET) ?: throw IllegalStateException("no password saved")
        val acct = JSONObject().put("host", host).put("port", 993).put("user", user(app)).put("password", password).put("limit", limit)
        val conn = Tls(host, 993)
        try {
            return JSONArray(app.engine.mailScanConnection(conn, acct.toString()))
        } finally {
            conn.close()
        }
    }
}

@Composable
fun InboxCheckCard(app: SentinelApp) {
    var host by remember { mutableStateOf(InboxCheck.host(app)) }
    var user by remember { mutableStateOf(InboxCheck.user(app)) }
    var password by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    var results by remember { mutableStateOf<JSONArray?>(null) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Inbox Check", fontWeight = FontWeight.Bold)
            Text(
                "Checks your newest emails for messages that impersonate an institution. Read-only: nothing is marked read, moved or deleted. Messages are checked on this phone; only the sender, date and verdict are shown. For accounts that allow an app password over IMAP (for example iCloud, Yahoo, AOL, Fastmail). Outlook and Gmail sign-in come later.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedTextField(value = host, onValueChange = { host = it }, label = { Text("IMAP server (for example imap.mail.me.com)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = user, onValueChange = { user = it }, label = { Text("Email address") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                value = password, onValueChange = { password = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                label = { Text(if (InboxCheck.hasPassword(app)) "App password (saved; type to replace)" else "App password") },
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            )
            Button(onClick = {
                InboxCheck.save(app, host, user, password.ifEmpty { null })
                password = ""
                status = "Checking..."
                results = null
                kotlin.concurrent.thread {
                    try {
                        results = InboxCheck.scan(app)
                        status = ""
                    } catch (e: Exception) {
                        status = "Could not check: ${e.message}"
                    }
                }
            }, enabled = host.isNotBlank() && user.isNotBlank() && (password.isNotEmpty() || InboxCheck.hasPassword(app))) { Text("Check inbox") }
            if (status.isNotEmpty()) Text(status, style = MaterialTheme.typography.bodySmall)
            results?.let { r ->
                if (r.length() == 0) Text("No messages to check.")
                for (i in 0 until r.length()) {
                    val m = r.getJSONObject(i)
                    val color = when (m.optString("level")) { "danger" -> Color(0xFFB42318); "verified" -> Color(0xFF1F7A3A); "ok" -> Color.Unspecified; else -> Color(0xFF8A5A00) }
                    Text(m.optString("headline"), color = color, fontWeight = FontWeight.SemiBold)
                    Text(m.optString("from") + "  " + m.optString("date"), style = MaterialTheme.typography.bodySmall)
                }
            }
            if (InboxCheck.hasPassword(app)) TextButton(onClick = { InboxCheck.forget(app); host = ""; user = ""; results = null }) { Text("Forget this account") }
        }
    }
}
