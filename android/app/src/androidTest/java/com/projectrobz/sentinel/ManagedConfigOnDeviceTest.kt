package com.projectrobz.sentinel

import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine
import uniffi.sentinel_ffi.outcomeSummary

/**
 * Workforce edition W10: the managed configuration a company's device management gives the app
 * (company directory, its pin, an emergency stop) loads into the engine on the device, and the
 * app then answers for the company's own contacts. The fixtures in assets/workforce were made
 * with `sentinel directory keygen | sign | stop` (fictional company "Acme"; the secret keys were
 * not kept). This test passes the configuration as the Bundle Android's RestrictionsManager
 * returns; it does not run a device management product.
 */
@RunWith(AndroidJUnit4::class)
class ManagedConfigOnDeviceTest {
    private fun asset(name: String): String =
        InstrumentationRegistry.getInstrumentation().context.assets.open("workforce/$name").bufferedReader().readText()

    private fun config(directory: String?, pin: String?, stop: String? = null) = Bundle().apply {
        directory?.let { putString(ManagedConfig.DIRECTORY, it) }
        pin?.let { putString(ManagedConfig.PIN, it) }
        stop?.let { putString(ManagedConfig.STOP, it) }
    }

    private fun summary(engine: SentinelEngine, item: String): JSONObject =
        JSONObject(outcomeSummary(engine.receive(item, nowSecs() + 5u)))

    @Test
    fun theCompanyDirectoryFromManagedConfigurationIsUsedOnEveryItem() {
        val engine = SentinelEngine.sample("balanced", nowSecs())
        // a phone no company manages: nothing changes
        assertEquals("No company directory (not managed by a company)", ManagedConfig.apply(engine, Bundle(), nowSecs()))

        val status = ManagedConfig.apply(engine, config(asset("directory.json"), asset("pin.json"), asset("stop.json")), nowSecs())
        assertEquals("Company directory: Acme (directory 1), 1 key(s) revoked by an emergency stop", status)

        val fake = summary(engine, """{"channel":"sms","from":"+1 555 0199","body":"This is the IT Service Desk. Install this tool: AnyDesk"}""")
        assertEquals("Warning: this is not Acme IT Help Desk. Contact them at +1 555 0100", fake.getString("headline"))
        assertTrue(!fake.getString("headline").contains("0199"))

        val real = summary(engine, """{"channel":"call","from":"+1 555 0100","body":"","evidence":{"stir":"A"}}""")
        assertEquals("Verified: Acme IT Help Desk", real.getString("headline"))

        val bank = summary(
            engine,
            """{"channel":"email","from":"ar@northwind.example","body":"We changed banks. Please update our bank details.","evidence":{"dkim_domain":"northwind.example","dmarc_pass":true}}""",
        )
        assertTrue(bank.getString("headline"), bank.getString("headline").startsWith("Caution: confirm any bank detail change with Acme"))
    }

    @Test
    fun aWrongOrIncompleteConfigurationIsRefusedAndNothingIsLoaded() {
        val engine = SentinelEngine.sample("balanced", nowSecs())
        val dir = asset("directory.json")
        assertTrue(ManagedConfig.apply(engine, config(dir, null), nowSecs()).startsWith("Company directory not loaded"))
        // a pin for another tenant
        val other = JSONObject(asset("pin.json")).put("tenant", "globex").toString()
        assertTrue(ManagedConfig.apply(engine, config(dir, other), nowSecs()).startsWith("Company directory refused"))
        // an edited directory: the signature no longer matches
        val edited = dir.replace("+1 555 0100", "+1 555 0199")
        assertTrue(ManagedConfig.apply(engine, config(edited, asset("pin.json")), nowSecs()).startsWith("Company directory refused"))
        assertEquals("[]", engine.directories())
        // so the fake help desk gets no company wording
        val fake = summary(engine, """{"channel":"sms","from":"+1 555 0199","body":"This is the IT Service Desk. Install this tool: AnyDesk"}""")
        assertTrue(!fake.getString("headline").contains("Acme"))
    }
}
