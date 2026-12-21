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
    fun anOutOfDateRegistryIsShownAndACurrentOneIsNot() {
        // the sample registry lives 30 days; one issued 60 days ago has expired
        val old = SentinelEngine.sample("balanced", nowSecs() - 60u * 86_400u)
        assertEquals(RegistryNotice.TEXT, RegistryNotice.text(old, nowSecs()))
        val current = SentinelEngine.sample("balanced", nowSecs())
        assertEquals(null, RegistryNotice.text(current, nowSecs()))
    }

    @Test
    fun noUpdatePromptWithoutASignedMinimum() {
        // the sample registry names no minimum app version, so no build is asked to update;
        // releases that do are tested in crates/sentinel-ffi/tests/min_app_version.rs
        val e = SentinelEngine.sample("balanced", nowSecs())
        val app = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        assertTrue(UpdateNotice.build(app) >= 1u)
        assertEquals(null, UpdateNotice.text(e, UpdateNotice.build(app)))
        assertEquals(null, UpdateNotice.text(e, 0u))
    }

    @Test
    fun savedStateRestoresOnTheDevice() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val saved = e.durableState()
        assertTrue(saved, JSONObject(saved).getLong("registry_serial") == 1L)
        val again = SentinelEngine.sampleResumed(saved, "balanced", nowSecs())
        assertEquals(JSONObject(saved).getLong("registry_serial"), JSONObject(again.durableState()).getLong("registry_serial"))
        val refused = runCatching { SentinelEngine.sampleResumed("{\"format\":1,\"registry_serial\":99,\"pass_seen\":{}}", "balanced", nowSecs()) }
        assertTrue("a newer saved serial than the bundled registry must be refused", refused.isFailure)
    }

    @Test
    fun shopCheckStopsALookalikeStoreOnTheDevice() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val o = JSONObject(e.checkShop("{\"url\":\"https://yeti-clearance.shop/p\"}"))
        assertEquals("danger", o.getJSONObject("verdict").getString("level"))
        assertEquals("https://www.yeti.com", o.getJSONObject("verdict").getString("brand_site"))
        val ok = JSONObject(e.checkShop("{\"url\":\"https://www.yeti.com/\"}"))
        assertEquals("ok", ok.getJSONObject("verdict").getString("level"))
    }

    @Test
    fun verifyCallerOnTheDevice() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val unknown = JSONObject(e.verifyCaller("+1 555 0178", "", nowSecs()).checkJson)
        assertEquals("unknown", unknown.getString("result"))
        val harbor = JSONObject(e.verifyCaller("+1 800 555 0142", "Harbor Financial", nowSecs()).checkJson)
        assertEquals("cannot-confirm", harbor.getString("result"))
        assertTrue(harbor.getString("headline"), harbor.getString("headline").contains("not enrolled"))
    }

    @Test
    fun obliviousRequestsAreBuiltOnTheDevice() {
        // the device side of RFC 9458; the gateway side is tested in Rust
        val bad = runCatching { uniffi.sentinel_ffi.ObliviousRequest(byteArrayOf(1, 2), "GET", "/v1/intel/shops", "", "", ByteArray(0)) }
        assertTrue("a malformed gateway key is refused", bad.isFailure)
    }

    @Test
    fun sentinelIsOfferedToOpenWebLinks() {
        val ctx = androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().targetContext
        val view = android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse("https://example.com/"))
            .addCategory(android.content.Intent.CATEGORY_BROWSABLE)
        val handlers = ctx.packageManager.queryIntentActivities(view, android.content.pm.PackageManager.MATCH_ALL)
            .map { it.activityInfo.name }
        assertTrue("$handlers", handlers.any { it.endsWith(".LinkCheckActivity") })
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
    fun carrierStirResultReachesTheEngine() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val spoofed = Verdict.fromItem(e.receive(Items.message("call", "+1 800 555 0142", "", null, stirFailed = true), nowSecs()))
        assertEquals("Harbor Financial", spoofed.institution)
        assertTrue(spoofed.reasons.toString(), spoofed.reasons.contains("carrier-says-spoofed"))
        val signed = Verdict.fromItem(e.receive(Items.message("call", "+1 800 555 0142", "", "A"), nowSecs() + 1u))
        assertEquals("deliver-verified", signed.decision)
    }

    @Test
    fun enrollmentLinksAreStrict() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        assertEquals("harbor-financial", e.enrollFromUri("sentinel://enroll?v=1&i=harbor-financial&k=" + "ab".repeat(32)))
        val bad = try { e.enrollFromUri("sentinel://enroll?v=1&i=nobody&k=" + "ab".repeat(32)); false } catch (x: Exception) { true }
        assertTrue("unknown institution refused", bad)
    }
}
