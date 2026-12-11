package com.projectrobz.sentinel

import android.app.Notification
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Chat-app messages read from notifications, checked, and counted in the weekly report. */
@RunWith(AndroidJUnit4::class)
class ChatAndReportOnDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    private fun chat(sender: String, vararg texts: String, summary: Boolean = false): Notification {
        val style = NotificationCompat.MessagingStyle(Person.Builder().setName("Me").build())
        texts.forEachIndexed { i, t -> style.addMessage(t, 1_000L + i, Person.Builder().setName(sender).build()) }
        return NotificationCompat.Builder(ctx, "test").setSmallIcon(android.R.drawable.ic_dialog_info)
            .setStyle(style).setGroupSummary(summary).setGroup("g").build()
    }

    @Test
    fun theNewestMessageIsReadOnlyFromChatApps() {
        val n = chat("+44 7700 900123", "hello", "Harbor Financial: your card is frozen, verify at harbor-card.example/login")
        val m = ChatNotificationListener.chatMessage("com.whatsapp", n)
        assertEquals("+44 7700 900123", m?.first)
        assertTrue(m!!.second.startsWith("Harbor Financial: your card is frozen"))
        assertNull("not a chat app", ChatNotificationListener.chatMessage("com.example.game", n))
        assertNull("SMS apps are checked by the SMS receiver", ChatNotificationListener.chatMessage("com.google.android.apps.messaging", n))
        assertNull("group summaries repeat messages", ChatNotificationListener.chatMessage("com.whatsapp", chat("x", "y", summary = true)))
    }

    @Test
    fun aChatScamIsFlaggedCountedOnceAndAFriendIsNot() {
        val app = SentinelApp.get(ctx)
        val before = WeeklyReports.current(app).getJSONObject("chats")
        val scam = "Harbor Financial security: card frozen. Verify within 1 hour at harbor-card-verify.example/login " + System.nanoTime()
        val v = ChatNotificationListener.check(ctx, "com.whatsapp", "+44 7700 900123", scam)
        assertNotNull(v)
        assertTrue("got ${v!!.decision}", v.decision in setOf("warn", "quarantine"))
        assertEquals("Harbor Financial", v.institution)
        assertNull("the same message re-posted is not checked again", ChatNotificationListener.check(ctx, "com.whatsapp", "+44 7700 900123", scam))
        val friend = ChatNotificationListener.check(ctx, "org.telegram.messenger", "Sam", "Dinner Friday? see you " + System.nanoTime().toString().map { 'a' + (it - '0') }.joinToString(""))
        assertEquals("deliver", friend!!.decision)
        // the tally is updated off the main thread
        Thread.sleep(1500)
        val after = WeeklyReports.current(app).getJSONObject("chats")
        assertEquals(before.getInt("checked") + 2, after.getInt("checked"))
        assertEquals(before.getInt("warned") + before.getInt("stopped") + 1, after.getInt("warned") + after.getInt("stopped"))
        val week = WeeklyReports.current(app).toString()
        assertFalse("the weekly record holds no message, number or name", listOf("Harbor", "7700", "frozen", "Sam", "Dinner").any { week.contains(it) })
        android.util.Log.i("SentinelTest", "weekly tally after chat checks: chats $after")
    }
}
