package com.projectrobz.sentinel

import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine
import uniffi.sentinel_ffi.SentinelException

/**
 * Milestone 3 sign-off item: "A revoked institution key is refused on a phone that has been
 * offline since the revocation was published, once it syncs." Against the K6-hosted test
 * institution (scripts/pilot-test-env.py --serve): the phone confirms a real call, asks the
 * environment to publish registry release 2 (revoking the institution's signing key) in a few
 * seconds, goes into airplane mode, and stays offline while the release is published. Back
 * online, it syncs the registry through the service and the oblivious relay, and the same
 * institution's beacon, still signed with the revoked key, no longer confirms anything.
 * Skipped without the `pilotEnv` instrumentation argument.
 */
@RunWith(AndroidJUnit4::class)
class RevocationOnDeviceTest {
    private fun http(url: String, method: String = "GET", body: String? = null, bearer: String? = null): String {
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 8000
        c.readTimeout = 8000
        bearer?.let { c.setRequestProperty("authorization", "Bearer $it") }
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("content-type", "application/json")
            c.outputStream.use { it.write(body.toByteArray()) }
        } else if (method == "POST") {
            c.doOutput = true
            c.outputStream.use { }
        }
        assertEquals("$method $url", 200, c.responseCode)
        return c.inputStream.bufferedReader().use { it.readText() }
    }

    private fun shell(cmd: String): String {
        val pfd = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(cmd)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readText() }
    }

    private fun log(s: String) = android.util.Log.i("SentinelTest", "revocation sign-off: $s")

    @Test
    fun aRevokedKeyIsRefusedOnceAPhoneThatWasOfflineSyncs() {
        val envUrl = InstrumentationRegistry.getArguments().getString("pilotEnv")
        assumeTrue("no pilot test environment", envUrl != null)
        val env = JSONObject(http("$envUrl/env.json"))
        val app = SentinelApp.get(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(ShopCheck.setRelay(app, env.getString("service")))
        assertTrue(ShopCheck.setOblivious(app, env.getString("oblivious")))
        val inst = env.getString("institution")
        val number = env.getString("number")
        val root = env.getJSONObject("root").toString()

        // release 1, enrollment and a real call: confirmed while the key is good
        val reg1 = ShopCheck.call(app, "GET", "/v1/registry", null)
        assertEquals(200, reg1?.first)
        val e = SentinelEngine(root, reg1!!.second, "balanced", nowSecs())
        val bank = env.getString("bank")
        val link = JSONObject(http("$bank/v1/enroll", "POST", JSONObject().put("customer_ref", "revocation-A").toString(), env.getString("desk_key"))).getString("enrollment_uri")
        assertEquals(inst, e.enrollFromUri(link))
        fun recordCall() = assertTrue(JSONObject(http("$bank/v1/contacts", "POST",
            JSONObject().put("customer_ref", "revocation-A").put("channel", "call").put("origin", number).toString(),
            env.getString("dialer_key"))).getBoolean("recorded"))
        recordCall()
        // The service caches each institution's beacon for 20 seconds. When another test
        // (PilotInstitutionOnDeviceTest) fetched it just before, the cached copy predates
        // this call: fetch again once the cache window has passed.
        var before = JSONObject()
        for (attempt in 0..1) {
            if (attempt == 1) Thread.sleep(21_000)
            val b1 = ShopCheck.call(app, "GET", "/v1/beacon/$inst", null)
            assertEquals(200, b1?.first)
            e.addBeacon(b1!!.second)
            before = JSONObject(e.verifyCaller(number, "", nowSecs()).checkJson)
            if (before.getString("result") == "confirmed") break
        }
        log("before: ${before.getString("result")} (${before.getString("headline")})")
        assertEquals("confirmed", before.getString("result"))

        // the revocation is published while this phone is offline
        val pub = JSONObject(http("$envUrl/revoke?after=8", "POST"))
        shell("cmd connectivity airplane-mode enable")
        try {
            Thread.sleep(3000)
            assertNull("offline: the service must be unreachable", ShopCheck.call(app, "GET", "/v1/registry", null))
            log("offline (airplane mode); release 2 revoking ${pub.getString("revoking").take(12)}... is published meanwhile")
            Thread.sleep(12000)
            assertNull("still offline", ShopCheck.call(app, "GET", "/v1/registry", null))
        } finally {
            shell("cmd connectivity airplane-mode disable")
        }

        // back online: sync, then the institution's next beacon (signed with the revoked key)
        try {
            syncAndCheck(app, e, inst, number, pub.getLong("serial"), ::recordCall)
        } finally {
            // test environment only: publish the next release without the revocation, so other
            // tests in the same run see a working institution
            http("$envUrl/restore", "POST")
        }
    }

    private fun syncAndCheck(app: SentinelApp, e: SentinelEngine, inst: String, number: String, serial: Long, recordCall: () -> Unit) {
        var reg2: Pair<Int, String>? = null
        for (i in 0 until 30) {
            reg2 = ShopCheck.call(app, "GET", "/v1/registry", null)
            if (reg2?.first == 200 && JSONObject(reg2.second).getJSONObject("body").getLong("serial") == serial) break
            Thread.sleep(1000)
        }
        assertEquals(200, reg2?.first)
        assertEquals(serial, JSONObject(reg2!!.second).getJSONObject("body").getLong("serial"))
        e.updateRegistry(reg2.second, nowSecs())
        log("back online, synced registry release $serial")
        recordCall()
        val b2 = ShopCheck.call(app, "GET", "/v1/beacon/$inst", null)
        assertEquals(200, b2?.first)
        val refusedBeacon = try {
            e.addBeacon(b2!!.second)
            false
        } catch (x: SentinelException) {
            log("beacon signed with the revoked key refused: ${x.message}")
            true
        }
        val after = JSONObject(e.verifyCaller(number, "", nowSecs()).checkJson)
        log("after: ${after.getString("result")} (${after.getString("headline")})")
        assertNotEquals("a revoked key must not confirm a call", "confirmed", after.getString("result"))
        log("result: revoked key refused (beacon refused: $refusedBeacon, call ${after.getString("result")})")
    }
}
