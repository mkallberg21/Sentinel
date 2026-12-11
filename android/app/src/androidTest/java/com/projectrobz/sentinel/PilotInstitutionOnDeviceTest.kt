package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Milestone 3 sign-off on Android: against a K6-hosted test institution (its beacon service,
 * the Sentinel service and an oblivious relay, run by scripts/pilot-test-env.py --serve on
 * the emulator's host), a call the institution placed shows CONFIRMED on an enrolled phone,
 * a spoofed call from the same number shows NOT CONFIRMED, and the institution cannot tell
 * which customer downloaded its beacon. CI passes the environment's address as the
 * `pilotEnv` instrumentation argument; without it this test is skipped.
 */
@RunWith(AndroidJUnit4::class)
class PilotInstitutionOnDeviceTest {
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
        }
        assertEquals("$method $url", 200, c.responseCode)
        return c.inputStream.bufferedReader().use { it.readText() }
    }

    @Test
    fun aRealCallIsConfirmedAndASpoofedOneIsNot() {
        val envUrl = InstrumentationRegistry.getArguments().getString("pilotEnv")
        assumeTrue("no pilot test environment", envUrl != null)
        val env = JSONObject(http("$envUrl/env.json"))
        val app = SentinelApp.get(InstrumentationRegistry.getInstrumentation().targetContext)
        assertTrue(ShopCheck.setRelay(app, env.getString("service")))
        assertTrue(ShopCheck.setOblivious(app, env.getString("oblivious")))
        val inst = env.getString("institution")
        val number = env.getString("number")

        // the registry comes from the service through the oblivious relay; the root key is
        // given here (a production app has it built in)
        val reg = ShopCheck.call(app, "GET", "/v1/registry", null)
        assertEquals(200, reg?.first)
        val root = env.getJSONObject("root").toString()

        // the institution enrolls two customers and its dialer records a call to the first
        val bank = env.getString("bank")
        val desk = env.getString("desk_key")
        val linkA = JSONObject(http("$bank/v1/enroll", "POST", JSONObject().put("customer_ref", "android-A").toString(), desk)).getString("enrollment_uri")
        val linkB = JSONObject(http("$bank/v1/enroll", "POST", JSONObject().put("customer_ref", "android-B").toString(), desk)).getString("enrollment_uri")
        val rec = JSONObject(http("$bank/v1/contacts", "POST",
            JSONObject().put("customer_ref", "android-A").put("channel", "call").put("origin", number).toString(), env.getString("dialer_key")))
        assertTrue(rec.getBoolean("recorded"))

        fun phone(link: String): JSONObject {
            val e = SentinelEngine(root, reg!!.second, "balanced", nowSecs())
            assertEquals(inst, e.enrollFromUri(link))
            // the beacon through the service and the oblivious relay, as the app fetches it
            val b = ShopCheck.call(app, "GET", "/v1/beacon/$inst", null)
            assertEquals(200, b?.first)
            e.addBeacon(b!!.second)
            return JSONObject(e.verifyCaller(number, "", nowSecs()).checkJson)
        }
        val a = phone(linkA)
        val b = phone(linkB)
        android.util.Log.i("SentinelTest", "pilot sign-off: real call ${a.getString("result")} (${a.getString("headline")})")
        android.util.Log.i("SentinelTest", "pilot sign-off: spoofed call ${b.getString("result")} (${b.getString("headline")})")
        assertEquals("the institution's real call", "confirmed", a.getString("result"))
        assertEquals("a spoofed call from the same number", "not-confirmed", b.getString("result"))

        // what the institution saw: the Sentinel service fetching its beacon, nothing about either phone
        val seen = JSONArray(http("$envUrl/seen.json"))
        assertTrue("the institution saw ${seen.length()} downloads", seen.length() in 1..2)
        val flat = seen.toString().lowercase()
        for (leak in listOf("android-a", "android-b", "forwarded", "x-real-ip", "cookie", "authorization", "okhttp", "dalvik")) {
            assertFalse("$leak in what the institution saw: $flat", flat.contains(leak))
        }
        android.util.Log.i("SentinelTest", "pilot sign-off: the institution saw ${seen.length()} beacon download(s), none naming a phone or customer")
    }
}
