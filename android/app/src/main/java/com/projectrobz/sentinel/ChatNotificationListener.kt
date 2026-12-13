package com.projectrobz.sentinel

import android.app.Notification
import android.content.ComponentName
import android.content.Context
import android.os.Bundle
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import androidx.core.app.NotificationManagerCompat

/**
 * Checks messages from chat and social-media apps (WhatsApp, Messenger, Instagram,
 * Telegram, Signal, dating apps and others) as they arrive, from their notifications, and
 * warns when one is a scam. The user turns this on in Android's notification access
 * settings. Only the apps in [CHAT_APPS] are read; the text goes straight into the engine's
 * locked memory and is not kept, logged or sent. Texts (SMS) are checked by [SmsReceiver],
 * so SMS apps are not in the list.
 */
class ChatNotificationListener : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification) {
        val msg = chatMessage(sbn.packageName, sbn.notification) ?: return
        kotlin.concurrent.thread { check(applicationContext, sbn.packageName, msg.first, msg.second) }
    }

    companion object {
        /** Package name to the name shown in a warning. */
        val CHAT_APPS = mapOf(
            "com.whatsapp" to "WhatsApp",
            "com.whatsapp.w4b" to "WhatsApp Business",
            "com.facebook.orca" to "Messenger",
            "com.facebook.mlite" to "Messenger Lite",
            "com.facebook.katana" to "Facebook",
            "com.instagram.android" to "Instagram",
            "org.telegram.messenger" to "Telegram",
            "org.telegram.messenger.web" to "Telegram",
            "org.thunderdog.challegram" to "Telegram X",
            "org.thoughtcrime.securesms" to "Signal",
            "com.viber.voip" to "Viber",
            "com.snapchat.android" to "Snapchat",
            "com.discord" to "Discord",
            "jp.naver.line.android" to "LINE",
            "com.tencent.mm" to "WeChat",
            "com.kakao.talk" to "KakaoTalk",
            "com.zhiliaoapp.musically" to "TikTok",
            "com.twitter.android" to "X",
            "com.linkedin.android" to "LinkedIn",
            "com.google.android.apps.dynamite" to "Google Chat",
            "com.microsoft.teams" to "Teams",
            "com.skype.raider" to "Skype",
            "com.tinder" to "Tinder",
            "com.bumble.app" to "Bumble",
            "co.hinge.app" to "Hinge",
            "com.match.android.matchmobile" to "Match",
            "ch.threema.app" to "Threema",
        )

        // Notifications are re-posted when a conversation updates; check each message once.
        // Only a hash of (app, text) is kept, in memory, for the last few hundred messages.
        private val seen = java.util.LinkedHashSet<Int>()

        @Synchronized
        private fun firstTime(pkg: String, text: String): Boolean {
            val h = (pkg + "\u0000" + text).hashCode()
            if (!seen.add(h)) return false
            if (seen.size > 300) seen.remove(seen.first())
            return true
        }

        /** (sender, newest message text) from a chat app's notification, or null. */
        fun chatMessage(pkg: String, n: Notification): Pair<String, String>? {
            if (pkg !in CHAT_APPS) return null
            if (n.flags and Notification.FLAG_GROUP_SUMMARY != 0 || n.flags and Notification.FLAG_ONGOING_EVENT != 0) return null
            val x = n.extras ?: return null
            // MessagingStyle: the newest message and its sender
            val msgs = x.getParcelableArray(Notification.EXTRA_MESSAGES)
            val last = msgs?.lastOrNull() as? Bundle
            val text = last?.getCharSequence("text")?.toString()
                ?: x.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
                ?: x.getCharSequence(Notification.EXTRA_TEXT)?.toString()
                ?: return null
            if (text.isBlank()) return null
            val from = last?.getCharSequence("sender")?.toString()
                ?: x.getCharSequence(Notification.EXTRA_TITLE)?.toString()
                ?: ""
            return from to text
        }

        /** Check one chat message; warn if it is a scam. Returns the verdict, or null if skipped. */
        fun check(ctx: Context, pkg: String, from: String, text: String): Verdict? {
            if (!firstTime(pkg, text)) return null
            val app = SentinelApp.get(ctx)
            BeaconFetcher.fresh(app) // already off the main thread
            val v = runCatching { Verdict.fromItem(app.receive(Items.message("chat", from, text), nowSecs())) }.getOrNull() ?: return null
            app.record("chat", v)
            if (v.decision in setOf("quarantine", "warn")) Notifier.showChat(ctx, v, CHAT_APPS[pkg] ?: "a chat app")
            return v
        }

        fun enabled(ctx: Context): Boolean = NotificationManagerCompat.getEnabledListenerPackages(ctx).contains(ctx.packageName)

        fun component(ctx: Context) = ComponentName(ctx, ChatNotificationListener::class.java)
    }
}
