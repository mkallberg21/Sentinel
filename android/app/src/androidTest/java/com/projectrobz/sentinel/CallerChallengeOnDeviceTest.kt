package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The voice challenge on the phone: the code word is kept only as an encrypted salted hash. */
@RunWith(AndroidJUnit4::class)
class CallerChallengeOnDeviceTest {
    private val c = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun codeWordIsCheckedLooselyAndNeverStored() {
        CallerChallenge.clear(c)
        assertNull("no word set yet", CallerChallenge.check(c, "anything"))
        assertFalse("too short", CallerChallenge.set(c, "ab"))
        assertTrue(CallerChallenge.set(c, "Blue Heron"))
        assertTrue(CallerChallenge.isSet(c))
        assertEquals(true, CallerChallenge.check(c, "  blue-heron! "))
        assertEquals(false, CallerChallenge.check(c, "grey heron"))
        // neither the stored form nor its decrypted content contains the word
        val raw = SecureStore.stored(c, "code-word")!!
        val plain = SecureStore.get(c, "code-word")!!
        for (s in listOf(raw, plain)) {
            assertFalse(s.lowercase().contains("heron"))
            assertFalse(s.lowercase().contains("blue"))
        }
        CallerChallenge.clear(c)
        assertFalse(CallerChallenge.isSet(c))
        assertNull(CallerChallenge.check(c, "blue heron"))
    }

    @Test
    fun repeatBackPhrasesAreFresh() {
        val a = CallerChallenge.phrase()
        val b = CallerChallenge.phrase()
        assertTrue(a, a.split(",").size >= 3)
        assertNotEquals(a, b)
    }
}
