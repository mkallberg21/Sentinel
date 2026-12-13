package com.projectrobz.sentinel

import android.net.TrafficStats
import android.os.Debug
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Energy and resource measurement (docs/energy/BASELINE.md). Each test logs one JSON line
 * under the tag SentinelEnergy; nothing here estimates, every number is read on the phone.
 *
 * - idle: the process alive with nothing on screen and one enrolled institution, for
 *   `energyIdleMinutes` minutes (instrumentation argument; default 2). Records CPU time of
 *   the process, bytes sent and received by the app, beacon fetch rounds, and the
 *   battery statistics Android itself attributes to the app (batterystats, with the
 *   phone set to "unplugged" for the measurement and restored after).
 * - events: what runs on the main thread when a text or call arrives (Android runs
 *   BroadcastReceiver.onReceive and CallScreeningService.onScreenCall there), wall and
 *   thread CPU time over 50 repetitions; Verify Caller (off the main thread); memory.
 *
 * Budget assertions (docs/energy/BUDGETS.md) apply when the argument `energyGate` is "1".
 */
@RunWith(AndroidJUnit4::class)
class EnergyOnDeviceTest {
    private val ia = InstrumentationRegistry.getInstrumentation()
    private val args = InstrumentationRegistry.getArguments()
    private val app get() = ApplicationProvider.getApplicationContext<SentinelApp>()
    private val gate get() = args.getString("energyGate") == "1"

    private fun sh(cmd: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(ia.uiAutomation.executeShellCommand(cmd))
            .bufferedReader().use { it.readText() }

    private fun netBytes(): Long {
        val uid = Process.myUid()
        return maxOf(0, TrafficStats.getUidRxBytes(uid)) + maxOf(0, TrafficStats.getUidTxBytes(uid))
    }

    private fun device() = JSONObject()
        .put("maker", android.os.Build.MANUFACTURER).put("model", android.os.Build.MODEL)
        .put("android", android.os.Build.VERSION.RELEASE).put("api", android.os.Build.VERSION.SDK_INT)

    private fun log(o: JSONObject) {
        val line = o.toString()
        Log.i("SentinelEnergy", line)
        println(line)
    }

    private fun enrollSample() {
        app.enroll("sentinel://enroll?v=1&i=harbor-financial&k=" + "ab".repeat(32))
    }

    /** The lines batterystats prints for this app, plus the battery capacity. */
    private fun batteryLines(): JSONArray {
        val appId = Process.myUid() % 100000
        val tag = "u0a${appId - 10000}"
        val out = JSONArray()
        for (l in sh("dumpsys batterystats --charged ${app.packageName}").lines()) {
            val t = l.trim()
            if (t.startsWith("Capacity:") || t.startsWith("UID $tag") || t.startsWith("Uid $tag") ||
                t.contains("Estimated power use") || (t.startsWith("Computed drain:"))
            ) out.put(t)
        }
        return out
    }

    @Test
    fun idleWithNothingOnScreen() {
        enrollSample()
        val minutes = args.getString("energyIdleMinutes")?.toLongOrNull() ?: 2
        sh("dumpsys battery unplug")
        sh("dumpsys batterystats --reset")
        try {
            val r0 = BeaconFetcher.rounds
            val c0 = Process.getElapsedCpuTime()
            val n0 = netBytes()
            val t0 = SystemClock.elapsedRealtime()
            Thread.sleep(minutes * 60_000)
            val wallS = (SystemClock.elapsedRealtime() - t0) / 1000.0
            val o = JSONObject().put("scenario", "idle, process alive, nothing on screen")
                .put("device", device()).put("minutes", wallS / 60)
                .put("cpu_ms", Process.getElapsedCpuTime() - c0)
                .put("net_bytes", netBytes() - n0)
                .put("beacon_fetch_rounds", BeaconFetcher.rounds - r0)
                .put("batterystats", batteryLines())
            log(o)
            if (gate) {
                assertTrue("no beacon fetches while idle: $o", o.getLong("beacon_fetch_rounds") == 0L)
                // under 1 KB rather than 0: sockets from earlier tests in the same run may
                // still close during the window
                assertTrue("no network while idle: $o", o.getLong("net_bytes") < 1024L)
            }
        } finally {
            sh("dumpsys battery reset")
        }
    }

    /**
     * The event-driven fetch: an arriving call or text refreshes a stale beacon within its
     * deadline (the sample institution's beacon address does not resolve, so this also shows
     * a failed fetch cannot hold up the answer), and nothing is fetched for a customer with
     * no enrolled institution. Always asserted.
     */
    @Test
    fun beaconsAreFetchedOnlyWhenAnEventNeedsThem() {
        val ids = app.enrolled.toList()
        ids.forEach { app.unenroll(it) }
        val r0 = BeaconFetcher.rounds
        BeaconFetcher.fresh(app, 2_500)
        assertTrue("no enrolled institution, no fetch", BeaconFetcher.rounds == r0)
        enrollSample()
        Thread.sleep(300) // let the enrollment's own refresh run
        val r1 = BeaconFetcher.rounds
        val t = SystemClock.elapsedRealtime()
        BeaconFetcher.fresh(app, 2_500)
        val took = SystemClock.elapsedRealtime() - t
        log(JSONObject().put("scenario", "fetch at ring time").put("device", device())
            .put("took_ms", took).put("result", BeaconFetcher.lastResult))
        assertTrue("a stale beacon is fetched when a call arrives", BeaconFetcher.rounds == r1 + 1)
        assertTrue("the fetch respects its deadline (took $took ms)", took < 2_500 + 500)
    }

    private fun stats(ns: LongArray): JSONObject {
        ns.sort()
        val ms = { n: Long -> Math.round(n / 10_000.0) / 100.0 }
        return JSONObject().put("n", ns.size).put("median_ms", ms(ns[ns.size / 2]))
            .put("p95_ms", ms(ns[ns.size * 95 / 100])).put("max_ms", ms(ns.last()))
    }

    /** Wall and thread CPU time of [work] run [n] times on the main thread. */
    private fun onMain(n: Int, work: (Int) -> Unit): Pair<JSONObject, JSONObject> {
        val wall = LongArray(n)
        val cpu = LongArray(n)
        repeat(5) { i -> ia.runOnMainSync { work(i) } } // warm up
        for (i in 0 until n) {
            ia.runOnMainSync {
                val c = Debug.threadCpuTimeNanos()
                val t = System.nanoTime()
                work(i)
                wall[i] = System.nanoTime() - t
                cpu[i] = Debug.threadCpuTimeNanos() - c
            }
        }
        return stats(wall) to stats(cpu)
    }

    @Test
    fun eventsAndMemory() {
        enrollSample()
        val texts = listOf(
            "Harbor Financial: we detected unusual activity, verify at https://harbor-verify.example/login",
            "See you at six, bring the charger",
        )
        val (smsWall, smsCpu) = onMain(50) { i ->
            app.receive(Items.message("sms", "+1 202 555 01${10 + i % 80}", texts[i % 2]), nowSecs())
        }
        val (callWall, callCpu) = onMain(50) { i ->
            app.receive(Items.message("call", if (i % 2 == 0) "+1 800 555 0142" else "+1 202 555 0177", "", null), nowSecs())
        }
        // Verify Caller fetches beacons first; Android forbids network on the main thread
        val n0 = netBytes()
        val vc = LongArray(10)
        for (i in vc.indices) {
            val t = System.nanoTime()
            app.verifyCaller("+1 800 555 0142", "harbor-financial")
            vc[i] = System.nanoTime() - t
        }
        val vcNet = netBytes() - n0
        val mem = Debug.MemoryInfo().also { Debug.getMemoryInfo(it) }
        val o = JSONObject().put("scenario", "events").put("device", device())
            .put("sms_check_main_thread", JSONObject().put("wall", smsWall).put("cpu", smsCpu))
            .put("call_check_main_thread", JSONObject().put("wall", callWall).put("cpu", callCpu))
            .put("verify_caller_background", stats(vc).put("net_bytes_total", vcNet))
            .put("memory_kb", JSONObject().put("total_pss", mem.totalPss)
                .put("native_heap", Debug.getNativeHeapAllocatedSize() / 1024)
                .put("java_heap", (Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / 1024))
        log(o)
        if (gate) {
            // the budget is the main thread's own work (CPU time). Wall time is logged too, but
            // on a shared CI emulator it includes time the thread was not scheduled at all
            assertTrue("text check main thread p95 under 100 ms: $o", smsCpu.getDouble("p95_ms") < 100.0)
            assertTrue("call check main thread p95 under 100 ms: $o", callCpu.getDouble("p95_ms") < 100.0)
        }
    }
}
