package com.projectrobz.sentinel

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * Open-source notices: the licences of the third-party software built into the app, from
 * `assets/third-party-notices.txt` (made by scripts/notices/generate.py). Shown a paragraph
 * at a time so the long file scrolls smoothly.
 */
class NoticesActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val paragraphs = paragraphs(assets.open(ASSET).bufferedReader().use { it.readText() })
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    Box(Modifier.safeDrawingPadding()) {
                        LazyColumn(Modifier.padding(16.dp)) {
                            items(paragraphs) { Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(bottom = 8.dp)) }
                        }
                    }
                }
            }
        }
    }

    companion object {
        const val ASSET = "third-party-notices.txt"

        fun paragraphs(text: String): List<String> = text.split("\n\n").map { it.trim('\n') }.filter { it.isNotBlank() }

        fun open(from: Activity) = from.startActivity(Intent(from, NoticesActivity::class.java))
    }
}
