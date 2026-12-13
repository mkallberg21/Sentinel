package com.projectrobz.sentinel

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context

/**
 * Family Guardian in the background, with the platform job scheduler (no extra library):
 * about every 15 minutes while online, the guardian's phone collects new alerts and shows
 * each one as a notification, and the protected phone posts any alerts it queued while
 * offline. Scheduled only while a pairing exists; cancelled when both roles are stopped.
 *
 * Notification text is built only from the alert's fixed fields (Guardian.collect), so it
 * never holds message content, numbers or names.
 */
class GuardianJob : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        val app = application as SentinelApp
        kotlin.concurrent.thread {
            val texts = Guardian.collectTexts(app)
            texts?.forEach { Notifier.guardian(app, it) }
            Guardian.flush(app)
            runCatching { WeeklyReports.roll(app) }
            jobFinished(params, texts == null)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean = true

    companion object {
        private const val ID = 4207

        /** Schedule when a role is active, cancel when none is. Safe to call repeatedly. */
        fun sync(c: Context) {
            val js = c.getSystemService(JobScheduler::class.java)
            if (Guardian.side(c) == null && Guardian.sender(c) == null) {
                js.cancel(ID)
                return
            }
            if (js.getPendingJob(ID) != null) return
            js.schedule(
                JobInfo.Builder(ID, ComponentName(c, GuardianJob::class.java))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setPeriodic(15 * 60 * 1000L)
                    .setPersisted(true)
                    .build(),
            )
        }
    }
}
