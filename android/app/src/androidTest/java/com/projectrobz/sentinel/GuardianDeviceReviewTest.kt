package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Milestone 5 sign-off item 1: "The guardian receives an alert during the worked example, and a
 * review of the guardian's device shows no message content, numbers or names." The worked
 * example's steps arrive on the protected side (a scam text naming an institution, with a
 * number to call and a link, then the person about to open the link); the guardian collects
 * its alerts through the Sentinel service and the oblivious relay; then everything the
 * guardian role keeps on the device is read back and searched:
 *  - the guardian's own settings file, as raw bytes (`shared_prefs/guardian.xml`: the alerts
 *    it shows),
 *  - every `guardian.*` entry in SecureStore, decrypted (pairing keys and names),
 *  - the alert texts on screen.
 * One emulator plays both roles here, so the protected side's own history (verdict labels on
 * the protected person's phone) is not part of the review. A control plants a value in the
 * guardian's file and checks the search finds it. Needs the `sentinelRelay` and
 * `sentinelOblivious` instrumentation arguments; skipped without them.
 */
@RunWith(AndroidJUnit4::class)
class GuardianDeviceReviewTest {
    private val log = { s: String -> android.util.Log.i("SentinelTest", "guardian review: $s") }

    @Test
    fun theGuardiansDeviceHoldsNoContentNumbersOrNames() {
        val args = InstrumentationRegistry.getArguments()
        val relay = args.getString("sentinelRelay")
        val obl = args.getString("sentinelOblivious")
        assumeTrue("no test service", relay != null && obl != null)
        val app = SentinelApp.get(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(ShopCheck.setRelay(app, relay!!))
        assertTrue(ShopCheck.setOblivious(app, obl!!))
        Guardian.stop(app, guardianRole = true)
        Guardian.stop(app, guardianRole = false)

        val link = Guardian.becomeGuardian(app, "Grandma")!!
        Guardian.pair(app, link).getOrThrow()
        val scam = "Harbor Financial: unusual activity on your account. Call 202-555-0177 now or pay the unlock fee at https://harbor-unlock.example/pay"
        Guardian.after(app, app.engine.receive(Items.message("sms", "+1 202 555 0161", scam), nowSecs()))
        Guardian.after(app, app.engine.checkAction(Items.action("open-link", "https://harbor-unlock.example/pay"), nowSecs()), "open-link")
        assertNotNull("service reachable", Guardian.collect(app))
        val shown = Guardian.alerts.toList()
        log("alerts received: ${shown.size}; on screen: ${shown.joinToString(" | ")}")
        assertTrue("the guardian received the alert", shown.any { it.contains("before opening a link") })

        val dir = File(app.applicationInfo.dataDir, "shared_prefs/guardian.xml")
        val raw = { if (dir.exists()) dir.readText() else "" }
        val decrypted = listOf("guardian.sides", "guardian.side").mapNotNull { SecureStore.get(app, it) }
        val review = buildString {
            append(raw())
            decrypted.forEach { append('\n').append(it) }
            shown.forEach { append('\n').append(it) }
        }
        val planted = listOf(
            "Harbor", "harbor", "Financial", "unusual", "activity", "unlock", "/pay", "http", ".example",
            "202-555-0177", "2025550177", "202 555 0161", "2025550161", "+1 202",
        )
        val found = planted.filter { review.contains(it) }
        log("reviewed ${review.length} characters (guardian.xml ${raw().length}, ${decrypted.size} decrypted SecureStore entries, ${shown.size} alerts); planted values found: ${found.ifEmpty { "none" }}")
        assertEquals("no message content, numbers or names on the guardian's device", emptyList<String>(), found)

        // control: a planted value written into the guardian's own file is found by the same search
        app.getSharedPreferences("guardian", android.content.Context.MODE_PRIVATE).edit().putString("control", "harbor-unlock.example").commit()
        assertTrue("control found", raw().contains("harbor-unlock.example"))
        app.getSharedPreferences("guardian", android.content.Context.MODE_PRIVATE).edit().remove("control").commit()
        log("control: a value planted in guardian.xml is found by the same search")

        Guardian.stop(app, guardianRole = false)
        Guardian.stop(app, guardianRole = true)
    }
}
