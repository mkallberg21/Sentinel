package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.breachCheck
import uniffi.sentinel_ffi.breachPrefix
import uniffi.sentinel_ffi.shieldScan

/** Device safety scan on a real device or emulator: collection, the shared rules, and timing. */
@RunWith(AndroidJUnit4::class)
class DeviceScanOnDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun scanCollectsThisPhoneAndReports() {
        val t0 = System.nanoTime()
        val snap = DeviceScan.snapshot(ctx)
        val r = JSONObject(shieldScan(snap.toString()))
        val ms = (System.nanoTime() - t0) / 1e6
        // device facts only: log the shape, never app labels
        android.util.Log.i(
            "SentinelTest",
            "device scan: level=${r.getString("level")} score=${r.getInt("score")} findings=${r.getJSONArray("findings").length()} " +
                "apps_seen=${snap.getJSONArray("apps").length()} not_checked=${r.getJSONArray("not_checked")} ms=$ms",
        )
        assertTrue(r.getString("level") in setOf("protected", "check", "at_risk", "danger"))
        assertEquals("android", snap.getString("platform"))
        // the platform reports these on every supported Android version
        for (k in listOf("screen_lock", "developer_options", "usb_debugging", "call_active", "rooted", "security_patch_age_days")) {
            assertTrue("missing $k", snap.has(k))
        }
        assertFalse("no call during the test", snap.getBoolean("call_active"))
        assertFalse(r.getBoolean("scam_in_progress"))
        assertTrue("scan took $ms ms", ms < 2_000)
    }

    /** The scam pattern the scan exists for, through the real bindings. */
    @Test
    fun remoteAccessDuringACallIsCaught() {
        val s = JSONObject("""{"platform":"android","call_active":true,"apps":[{"id":"com.anydesk.anydeskandroid","label":"AnyDesk","accessibility":true,"running":true}]}""")
        val r = JSONObject(shieldScan(s.toString()))
        assertTrue(r.getBoolean("scam_in_progress"))
        assertEquals("danger", r.getString("level"))
    }

    @Test
    fun breachCheckSendsFiveCharacters() {
        assertEquals("5BAA6", breachPrefix("password"))
        val v = JSONObject(breachCheck("password", "1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n"))
        assertEquals(52256179L, v.getLong("times"))
    }
}
