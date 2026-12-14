package com.projectrobz.sentinel

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

object Notifier {
    private const val CHANNEL = "sentinel-alerts"
    private var next = 1

    fun createChannel(ctx: Context) {
        val ch = NotificationChannel(CHANNEL, "Scam alerts", NotificationManager.IMPORTANCE_HIGH)
        ch.description = "Warnings about calls, texts and links that impersonate a financial institution"
        ctx.getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
    }

    /** The notification never quotes the message: headline, reason and safe route only. */
    fun show(ctx: Context, v: Verdict) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(v.headline)
            .setContentText(v.detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(v.detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }

    /** A scam in a chat app. Names the app, never the message or the sender. */
    fun showChat(ctx: Context, v: Verdict, appName: String) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("$appName: ${v.headline}")
            .setContentText(v.detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(v.detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }

    /** Link Guard stopped a site: names the site (the user's own lookup) and why. */
    fun blockedSite(ctx: Context, site: String, why: String) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Sentinel stopped $site")
            .setContentText(why)
            .setStyle(NotificationCompat.BigTextStyle().bigText(why))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }

    /** A Family Guardian alert on the guardian's phone. The text comes only from the alert's fixed fields. */
    fun guardian(ctx: Context, text: String) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Family Guardian")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }

    /**
     * A call is ringing while a remote-access app can control the phone: the remote-access
     * scam. Names the app (the user's own device), never the caller.
     */
    fun remoteAccessDuringCall(ctx: Context, apps: List<String>) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val why = "${apps.joinToString(", ")} can control this phone. If this caller asks you to open it, share your screen or read out a code, hang up: no real bank, government office or tech company does that. Then turn off its access in Settings, Accessibility."
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Careful: someone may be able to control this phone")
            .setContentText(why)
            .setStyle(NotificationCompat.BigTextStyle().bigText(why))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }

    /** A text Sentinel could not check (too long for locked memory, or an engine error). */
    fun notChecked(ctx: Context) {
        if (ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val why = "It was too long to check safely on this phone. If it asks for money, codes or a call back, use the number on your card."
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Sentinel could not check a text")
            .setContentText(why)
            .setStyle(NotificationCompat.BigTextStyle().bigText(why))
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(ctx).notify(next++, n)
    }
}
