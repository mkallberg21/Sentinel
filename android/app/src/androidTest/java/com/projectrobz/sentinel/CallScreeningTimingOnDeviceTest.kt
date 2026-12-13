package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Milestone 1 feasibility item: Android gives a call screening app 5 seconds. This
 * measures what Sentinel does at ring time (the engine check of the caller, including the
 * contact beacon lookup for an enrolled institution) on the device, and logs the numbers
 * under the tag SentinelTiming for the test report. This is the engine part only: a stale
 * beacon is fetched first, on a background thread with a 2.5-second deadline
 * (BeaconFetcher.fresh, measured in EnergyOnDeviceTest).
 */
@RunWith(AndroidJUnit4::class)
class CallScreeningTimingOnDeviceTest {
    @Test
    fun ringTimeCheckIsFarInsideFiveSeconds() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        e.enrollFromUri("sentinel://enroll?v=1&i=harbor-financial&k=" + "ab".repeat(32))
        val callers = listOf("+1 800 555 0142", "+1 202 555 0177", "+1 555 0199", "+44 20 7946 0000")
        repeat(20) { e.receive(Items.message("call", callers[it % 4], "", null), nowSecs()) } // warm up
        val times = LongArray(400)
        for (i in times.indices) {
            val t0 = System.nanoTime()
            val out = e.receive(Items.message("call", callers[i % 4], "", if (i % 2 == 0) "A" else null), nowSecs())
            times[i] = System.nanoTime() - t0
            if (i == 0) {
                val o = JSONObject(out)
                assertTrue(o.toString(), o.has("decision") && o.has("beacon"))
            }
        }
        times.sort()
        val ms = { n: Long -> n / 1_000_000.0 }
        val line = "ring-time check on ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} " +
            "(${android.os.Build.SUPPORTED_ABIS.joinToString()}, Android ${android.os.Build.VERSION.RELEASE}): " +
            "${times.size} calls, median %.2f ms, 99th percentile %.2f ms, worst %.2f ms; limit 5000 ms".format(
                ms(times[times.size / 2]), ms(times[times.size * 99 / 100]), ms(times.last()),
            )
        android.util.Log.i("SentinelTiming", line)
        println(line)
        assertTrue(line, ms(times.last()) < 1000.0)
    }

    /**
     * Milestone 1: memory locking limits on phones. Android caps locked memory per app, so
     * the locked arena is smaller than on a computer; an item too big for it is held
     * (never checked outside locked memory). Logs the lock status and the largest text that
     * is still checked and erased with read-back.
     */
    @Test
    fun lockedMemoryLimitOnThePhone() {
        val e = SentinelEngine.sample("balanced", nowSecs())
        val status = JSONObject(uniffi.sentinel_ffi.erasureStatus())
        val limit = e.maxItemBytes().toInt()
        fun text(n: Int) = "Harbor Financial: your statement is ready. ".repeat(n / 43 + 1).take(n)
        // the largest text under the limit is checked and erased with read-back
        val fit = text(limit - 80)
        val o = JSONObject(e.receive(Items.message("sms", "+1 202 555 0100", fit), nowSecs()))
        val report = o.getJSONObject("receipt").getJSONObject("report")
        assertTrue(report.toString(), report.getBoolean("verified"))
        // a longer one is held without inspection, and the gate keeps working
        val held = runCatching { e.receive(Items.message("sms", "+1 202 555 0100", text(limit * 2)), nowSecs()) }
        assertTrue("oversized text is refused", held.isFailure && held.exceptionOrNull().toString().contains("larger than this device"))
        val after = JSONObject(e.receive(Items.message("sms", "+1 202 555 0100", "See you at six"), nowSecs()))
        assertTrue(after.getJSONObject("receipt").getJSONObject("report").getBoolean("verified"))
        val line = "locked memory on ${android.os.Build.MODEL} (${android.os.Build.SUPPORTED_ABIS.first()}): " +
            "${status.getJSONObject("lock").getString("detail")}; locked=${status.getJSONObject("lock").getBoolean("locked_in_ram")}; " +
            "largest item checked: $limit bytes (a ${fit.length}-character text used ${report.getLong("high_water")} of " +
            "${report.getLong("arena_bytes")} locked bytes, erased with read-back); a longer text is held and the gate stays usable"
        android.util.Log.i("SentinelTiming", line)
    }
}
