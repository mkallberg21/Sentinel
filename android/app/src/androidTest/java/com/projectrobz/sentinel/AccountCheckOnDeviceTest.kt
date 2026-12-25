package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.accountCheckItems

/** Account security check (change order 4): answers stay in app storage and drive the report. */
@RunWith(AndroidJUnit4::class)
class AccountCheckOnDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Before fun clean() = AccountCheck.clear(ctx)

    @After fun cleanAfter() = AccountCheck.clear(ctx)

    @Test
    fun noAnswersListsEveryQuestion() {
        val r = AccountCheck.report(ctx)
        val total = org.json.JSONArray(accountCheckItems()).length()
        assertEquals(total, r.getInt("total"))
        assertEquals(total, r.getInt("unanswered"))
        assertTrue(r.getString("summary").contains("Nothing is read from your accounts"))
    }

    @Test
    fun answersPersistAndHighGapsComeFirst() {
        AccountCheck.answer(ctx, "bank-alerts", "no")
        AccountCheck.answer(ctx, "email-two-step", "not-sure")
        AccountCheck.answer(ctx, "bank-two-step", "yes")
        // a fresh read from storage, as after an app restart
        val stored = AccountCheck.answers(ctx).getJSONObject("answers")
        assertEquals("yes", stored.getString("bank-two-step"))
        val r = AccountCheck.report(ctx)
        val first = r.getJSONArray("lines").getJSONObject(0)
        assertEquals("email-two-step", first.getString("id"))
        assertEquals("to-do", first.getString("status"))
        assertEquals(1, r.getInt("urgent"))
        assertEquals(1, r.getInt("done"))
    }

    @Test
    fun storedAnswersHoldOnlyFixedIdsAndChoices() {
        AccountCheck.answer(ctx, "carrier-pin", "yes")
        val a = AccountCheck.answers(ctx)
        assertEquals(setOf("format", "answers"), a.keys().asSequence().toSet())
        val ids = org.json.JSONArray(accountCheckItems()).let { arr -> (0 until arr.length()).map { arr.getJSONObject(it).getString("id") }.toSet() }
        val ans = a.getJSONObject("answers")
        for (k in ans.keys()) {
            assertTrue(k in ids)
            assertTrue(ans.getString(k) in setOf("yes", "no", "not-sure"))
        }
        assertFalse(JSONObject(AccountCheck.report(ctx).toString()).toString().contains("http"))
    }
}
