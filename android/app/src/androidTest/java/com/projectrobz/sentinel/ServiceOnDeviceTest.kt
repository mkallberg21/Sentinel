package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The app's service code on the device against a real Sentinel service, through a real
 * oblivious relay, both running on the emulator's host. CI passes their addresses as
 * instrumentation arguments; without them these tests are skipped.
 */
@RunWith(AndroidJUnit4::class)
class ServiceOnDeviceTest {
    private fun app(): SentinelApp {
        val args = InstrumentationRegistry.getArguments()
        val relay = args.getString("sentinelRelay")
        val obl = args.getString("sentinelOblivious")
        assumeTrue("no test service", relay != null && obl != null)
        val app = SentinelApp.get(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(ShopCheck.setRelay(app, relay!!))
        assertTrue(ShopCheck.setOblivious(app, obl!!))
        return app
    }

    /**
     * The service restarts with a new OHTTP key while the app holds the old one: the next
     * request is refused by the gateway once, the key is fetched again, and the request
     * goes through (docs/OPERATIONS.md, Backups).
     */
    @Test
    fun aChangedGatewayKeyIsFetchedAgain() {
        val app = app()
        val first = ShopCheck.call(app, "GET", "/v1/intel/shops", null)
        assertEquals(200, first?.first)
        val (o, k) = ShopCheck.keys!!
        // the same key with one public-key byte changed: still a valid X25519 key, so the
        // request is sealed, but the gateway cannot open it, as after a key change
        val stale = k.copyOf().also { it[5] = (it[5].toInt() xor 0x5a).toByte() }
        ShopCheck.keys = o to stale
        val again = ShopCheck.call(app, "GET", "/v1/intel/shops", null)
        assertEquals(200, again?.first)
        assertTrue("fresh key fetched", !ShopCheck.keys!!.second.contentEquals(stale))
    }

    @Test
    fun guardianAlertsThroughTheObliviousRelay() {
        val app = app()
        Guardian.stop(app, guardianRole = true)
        Guardian.stop(app, guardianRole = false)
        val link = Guardian.becomeGuardian(app)!!
        val code = Guardian.pair(app, link).getOrThrow()
        val scam = "Harbor Financial: unusual activity on your account. Act now: pay the \$500 unlock fee at https://harbor-unlock.example/pay today."
        Guardian.after(app, app.engine.receive(Items.message("sms", "", scam), nowSecs()))
        Guardian.after(app, app.engine.checkAction(Items.action("open-link", "https://harbor-unlock.example/pay"), nowSecs()), "open-link")
        assertNotNull("service reachable", Guardian.collect(app))
        val all = Guardian.alerts.joinToString("\n")
        android.util.Log.i("SentinelTest", "guardian sees: $all")
        assertEquals("both screens show the same code", code, Guardian.side(app)?.pairingCode())
        assertTrue(all, all.contains("before opening a link"))
        assertFalse("no content reaches the guardian", all.contains("Harbor") || all.contains("unlock"))
        // the daily summary is a proven range, never exact counts
        assertTrue("summary sent", Guardian.sendSummary(app))
        assertNotNull(Guardian.collect(app))
        val summary = Guardian.alerts.last()
        android.util.Log.i("SentinelTest", "guardian summary: $summary")
        assertTrue(summary, summary.startsWith("Person 1: Today: ") && "checked" !in summary && "warned" !in summary)
        Guardian.stop(app, guardianRole = false)
        assertNull("stopping forgets the keys", Guardian.sender(app))
        Guardian.stop(app, guardianRole = true)
    }

    /**
     * Household: one caregiver looks after two people and hears from each by the name they
     * gave; asking the fraud team for help reaches the caregiver too (caregiver mode). This
     * phone plays both parents' phones, pairing with both links.
     */
    @Test
    fun aHouseholdCaregiverHearsFromEachPersonByName() {
        val app = app()
        Guardian.stop(app, guardianRole = true)
        Guardian.stop(app, guardianRole = false)
        val mom = Guardian.becomeGuardian(app, "Mom")!!
        val dad = Guardian.becomeGuardian(app, "Dad")!!
        Guardian.pair(app, mom).getOrThrow()
        Guardian.pair(app, dad).getOrThrow()
        assertTrue("the same guardian twice is refused", Guardian.pair(app, mom).isFailure)
        Guardian.memberAlert(app, "think-scammed")
        assertNotNull("service reachable", Guardian.collect(app))
        val all = Guardian.alerts.joinToString("\n")
        android.util.Log.i("SentinelTest", "household caregiver sees: $all")
        assertTrue(all, all.contains("Mom: ") && all.contains("Dad: "))
        assertEquals(all, 2, Guardian.alerts.count { it.contains("think they have been scammed") })
        // five people and three guardians at most
        repeat(3) { assertNotNull(Guardian.becomeGuardian(app)) }
        assertNull("five people at most", Guardian.becomeGuardian(app))
        assertTrue(Guardian.pair(app, Guardian.people(app)[2].side.pairingUri()).isSuccess)
        assertTrue("three guardians at most", Guardian.pair(app, Guardian.people(app)[3].side.pairingUri()).isFailure)
        Guardian.stopGuardian(app, 0)
        assertEquals(2, Guardian.senders(app).size)
        Guardian.stop(app, guardianRole = false)
        Guardian.stop(app, guardianRole = true)
        assertTrue(Guardian.people(app).isEmpty())
    }

    @Test
    fun scamStoreReportThroughTheObliviousRelay() {
        val app = app()
        val store = "https://www.cedarline-outdoor-supply.com/item/2"
        assertTrue(ShopCheck.check(app, store)?.level != "danger")
        val r = ShopCheck.report(app, store)
        assertTrue(r, r.startsWith("Reported"))
        ShopCheck.refresh(app)
        assertEquals("danger", ShopCheck.check(app, "https://cedarline-outdoor-supply.com/other")?.level)
    }

    @Test
    fun scamNumberReportThroughTheObliviousRelay() {
        val app = app()
        val number = "+1 202 555 0199"
        val text = "Your parcel is waiting. Reply YES to reschedule."
        assertFalse(org.json.JSONObject(app.engine.receive(Items.message("sms", number, text), nowSecs())).optBoolean("reported_sender"))
        val r = ShopCheck.reportNumber(app, number)
        assertTrue(r, r.startsWith("Reported"))
        ShopCheck.refresh(app)
        val o = org.json.JSONObject(app.engine.receive(Items.message("sms", "(202) 555-0199", text), nowSecs()))
        assertTrue(o.toString(), o.optBoolean("reported_sender"))
    }

    @Test
    fun scamSenderReportThroughTheObliviousRelay() {
        val app = app()
        val text = "Your refund is ready. Reply with your card number to receive it."
        fun flagged(channel: String, from: String) =
            org.json.JSONObject(app.engine.receive(Items.message(channel, from, text), nowSecs())).optBoolean("reported_sender")
        assertFalse(flagged("sms", "REFUND-DESK"))
        assertFalse(flagged("email", "refunds.desk@mailbox.example"))
        for ((channel, sender) in listOf("sms" to "Refund-Desk", "email" to "Refund Desk <Refunds.Desk@Mailbox.example>")) {
            val r = ShopCheck.reportSender(app, channel, sender)
            assertTrue(r, r.startsWith("Reported"))
        }
        ShopCheck.refresh(app)
        assertTrue("reported sender ID flagged", flagged("sms", "REFUND DESK"))
        assertTrue("reported address flagged", flagged("email", "refunds.desk@mailbox.example"))
        assertFalse("control: another address at the same domain", flagged("email", "someone.else@mailbox.example"))
        assertFalse("control: another sender ID", flagged("sms", "REFUND-DESK2"))
    }
}
