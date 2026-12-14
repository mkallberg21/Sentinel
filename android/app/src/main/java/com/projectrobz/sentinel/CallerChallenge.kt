package com.projectrobz.sentinel

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.sentinel_ffi.codeWordMatches
import uniffi.sentinel_ffi.codeWordNew
import uniffi.sentinel_ffi.voiceChallengePhrase

/**
 * Voice challenge for unknown callers (docs/VOICE.md), as on the desktop:
 *  - a fresh repeat-back phrase to ask a caller to say back (a cloned voice played from a
 *    script struggles with words it did not expect);
 *  - the family code word, agreed in person and kept only as a slow, salted hash in
 *    SecureStore (Keystore-encrypted). The word itself is never stored.
 * Nothing here listens to a call: the user asks the question and types what they heard.
 */
object CallerChallenge {
    private const val NAME = "code-word"

    fun phrase(): String = voiceChallengePhrase()

    fun isSet(c: Context): Boolean = SecureStore.get(c, NAME) != null

    /** False if the word is too short (fewer than 4 letters). Slow by design: off the main thread. */
    fun set(c: Context, word: String): Boolean {
        val stored = runCatching { codeWordNew(word) }.getOrNull() ?: return false
        SecureStore.put(c, NAME, stored)
        return true
    }

    /** Null when no code word is set. Slow by design: off the main thread. */
    fun check(c: Context, heard: String): Boolean? {
        val stored = SecureStore.get(c, NAME) ?: return null
        return codeWordMatches(stored, heard)
    }

    fun clear(c: Context) = SecureStore.put(c, NAME, null)
}

@Composable
fun CallerChallengeCard(app: SentinelApp) {
    val scope = rememberCoroutineScope()
    var phrase by remember { mutableStateOf("") }
    var isSet by remember { mutableStateOf(CallerChallenge.isSet(app)) }
    var word by remember { mutableStateOf("") }
    var heard by remember { mutableStateOf("") }
    var note by remember { mutableStateOf("") }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Challenge a caller", fontWeight = FontWeight.Bold)
            Text(
                "If a caller says they are family in trouble, or from your bank, ask them to repeat a fresh phrase, or ask for your family code word. A cloned voice reading a script struggles with both.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(onClick = { phrase = CallerChallenge.phrase() }) {
                Text(if (phrase.isEmpty()) "Show a phrase to repeat" else "New phrase")
            }
            if (phrase.isNotEmpty()) Text("Ask them to say: $phrase", fontWeight = FontWeight.SemiBold)
            HorizontalDivider()
            Text("Family code word", fontWeight = FontWeight.SemiBold)
            if (!isSet) {
                Text("Agree on it in person. Only a scrambled form is kept on this phone.", style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(
                    value = word,
                    onValueChange = { word = it },
                    label = { Text("Code word") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(onClick = {
                    val w = word
                    word = ""
                    scope.launch {
                        val ok = withContext(Dispatchers.Default) { CallerChallenge.set(app, w) }
                        isSet = ok
                        note = if (ok) "Saved." else "Use at least 4 letters."
                    }
                }, enabled = word.isNotBlank()) { Text("Save code word") }
            } else {
                OutlinedTextField(
                    value = heard,
                    onValueChange = { heard = it },
                    label = { Text("What the caller said") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(onClick = {
                    val h = heard
                    heard = ""
                    scope.launch {
                        val m = withContext(Dispatchers.Default) { CallerChallenge.check(app, h) }
                        note = when (m) {
                            true -> "That matches your family code word."
                            false -> "That is not your family code word. Hang up and call them back on a number you know."
                            null -> "No code word is set."
                        }
                    }
                }, enabled = heard.isNotBlank()) { Text("Check") }
                TextButton(onClick = { CallerChallenge.clear(app); isSet = false; note = "Code word removed." }) {
                    Text("Remove code word")
                }
            }
            if (note.isNotEmpty()) Text(note, style = MaterialTheme.typography.bodySmall)
        }
    }
}
