package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine
import uniffi.sentinel_ffi.demoChecks
import uniffi.sentinel_ffi.erasureStatus

/** Runs the Rust engine on the device or emulator through the generated bindings. */
@RunWith(AndroidJUnit4::class)
class EngineOnDeviceTest {
    @Test
    fun workedExamplePassesOnDevice() {
        val a = JSONArray(demoChecks())
        val failed = (0 until a.length()).map { a.getJSONObject(it) }.filter { !it.getBoolean("pass") }
        assertTrue("failed: " + failed.joinToString { it.getString("what") + " got " + it.getString("actual") }, failed.isEmpty())
        assertTrue(a.length() >= 29)
    }

    @Test
    fun erasureStatusReportsTheDevice() {
        val s = JSONObject(erasureStatus())
        android.util.Log.i("SentinelTest", "erasure status: $s")
        assertTrue(s.getString("measurement").length == 64)
    }

    @Test
    fun impersonatingTextIsQuarantined() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val v = Verdict.fromItem(e.receive(Items.message("sms", "+1 555 0199", "Harbor Financial: unusual activity, call 555-0100"), nowSecs()))
        assertEquals("quarantine", v.decision)
        assertEquals("Harbor Financial", v.institution)
        assertTrue(v.erased)
    }

    @Test
    fun enrollmentLinksAreStrict() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        assertEquals("harbor-financial", e.enrollFromUri("sentinel://enroll?v=1&i=harbor-financial&k=" + "ab".repeat(32)))
        val bad = try { e.enrollFromUri("sentinel://enroll?v=1&i=nobody&k=" + "ab".repeat(32)); false } catch (x: Exception) { true }
        assertTrue("unknown institution refused", bad)
    }
}
