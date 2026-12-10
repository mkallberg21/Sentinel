package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Secrets at rest are encrypted under an Android Keystore key, on the device. */
@RunWith(AndroidJUnit4::class)
class SecureStoreOnDeviceTest {
    private val app get() = SentinelApp.get(InstrumentationRegistry.getInstrumentation().targetContext)

    @Test
    fun secretsAreEncryptedAtRestAndBoundToTheirName() {
        val secret = "sentinel://enroll?v=1&i=harbor-financial&k=" + "cd".repeat(32)
        SecureStore.put(app, "test.secret", secret)
        assertEquals(secret, SecureStore.get(app, "test.secret"))
        val raw = SecureStore.stored(app, "test.secret")!!
        assertFalse("nothing readable on disk", raw.contains("harbor") || raw.contains("cdcd"))
        // a value moved under another name does not decrypt (the name is bound in)
        assertNull(SecureStore.decrypt(raw, "other.name"))
        // tampering is refused
        val b = android.util.Base64.decode(raw.removePrefix("k1:"), android.util.Base64.NO_WRAP)
        b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte()
        val flipped = "k1:" + android.util.Base64.encodeToString(b, android.util.Base64.NO_WRAP)
        assertNull(SecureStore.decrypt(flipped, "test.secret"))
        SecureStore.put(app, "test.secret", null)
        assertNull(SecureStore.get(app, "test.secret"))
    }

    @Test
    fun enrollmentSurvivesARestartWithoutPlainSecrets() {
        val uri = "sentinel://enroll?v=1&i=harbor-financial&k=" + "ef".repeat(32)
        assertEquals("harbor-financial", app.enroll(uri))
        val raw = SecureStore.stored(app, "enrollments")
        assertNotNull(raw)
        assertFalse(raw!!.contains("efef"))
        assertTrue(SecureStore.get(app, "enrollments")!!.contains("harbor-financial"))
    }
}
