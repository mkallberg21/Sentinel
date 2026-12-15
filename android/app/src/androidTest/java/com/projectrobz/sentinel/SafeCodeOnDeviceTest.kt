package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Two-way safe code and panic help through the generated bindings. A matching code is
 * covered by the worked example (SC1), which also runs on the device: the phone has no way
 * to make a code itself, by design.
 */
@RunWith(AndroidJUnit4::class)
class SafeCodeOnDeviceTest {
    @Test
    fun safeCodeAnswersWithoutEverShowingACode() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val before = JSONObject(e.checkSafeCode("harbor-financial", "123456", nowSecs()))
        assertEquals("not-enrolled", before.getString("result"))
        assertTrue(before.getString("headline"), before.getString("headline").contains("+1 800 555 0142"))
        e.enroll("harbor-financial", "3c".repeat(32))
        assertEquals("not-a-code", JSONObject(e.checkSafeCode("harbor-financial", "12 34", nowSecs())).getString("result"))
        // a guess: right about 4 times in a million, so try two different ones
        val a = JSONObject(e.checkSafeCode("harbor-financial", "000000", nowSecs())).getString("result")
        val b = JSONObject(e.checkSafeCode("harbor-financial", "999999", nowSecs())).getString("result")
        assertTrue("$a $b", a == "no-match" || b == "no-match")
        val answer = JSONObject(e.checkSafeCode("harbor-financial", "000000", nowSecs())).toString()
        assertTrue("the answer never carries a code", !answer.contains("\"code\""))
    }

    @Test
    fun panicHelpListsTheEnrolledInstitutionFirst() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        e.enroll("harbor-financial", "3c".repeat(32))
        val first = JSONArray(e.panicRoutes()).getJSONObject(0)
        assertEquals("harbor-financial", first.getString("id"))
        assertEquals("+1 800 555 0142", first.getString("phone"))
        assertTrue(first.getBoolean("enrolled"))
    }
}
