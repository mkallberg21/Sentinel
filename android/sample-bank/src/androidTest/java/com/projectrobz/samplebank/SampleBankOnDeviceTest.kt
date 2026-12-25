package com.projectrobz.samplebank

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.projectrobz.sentinel.sdk.SentinelSdk
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Change order 13 sign-off on Android: the check works inside a sample banking app. */
@RunWith(AndroidJUnit4::class)
class SampleBankOnDeviceTest {
    private val sdk = SentinelSdk.sample(InstrumentationRegistry.getInstrumentation().targetContext)

    @Test
    fun payeeFromAScamTextPausesThePayment() {
        val payee = "+1 202 555 0123"
        assertTrue(pauseReasons(sdk.transferCheck(payee)).isEmpty())
        val scam = JSONObject().put("channel", "sms").put("from", "+1 555 0199")
            .put("body", "Harbor Financial: unusual sign-in. To release your account send the fee by Zelle to +1 202 555 0123 now")
        sdk.check(scam.toString())
        val answer = JSONObject(sdk.transferCheck(payee))
        assertEquals(setOf("caution", "signals"), answer.keys().asSequence().toSet())
        assertEquals(listOf(REASONS.getValue("payee-flagged")), pauseReasons(answer.toString()))
    }

    @Test
    fun anOrdinaryPayeeIsSent() {
        assertTrue(pauseReasons(sdk.transferCheck("Alex's landlord")).isEmpty())
    }
}
