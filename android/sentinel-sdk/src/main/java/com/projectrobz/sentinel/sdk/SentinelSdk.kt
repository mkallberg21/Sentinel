package com.projectrobz.sentinel.sdk

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONObject
import uniffi.sentinel_ffi.SentinelEngine

/**
 * Sentinel inside an institution's own app (docs/SDK.md).
 *
 * The same shared core as the Sentinel apps: every check runs on the phone, inside the
 * erasure gate, and nothing about a message, call or link leaves it. The SDK declares only
 * the INTERNET permission (registry, beacons, caller verification) and USE_BIOMETRIC (caller
 * verification); it reads no texts, calls or notifications itself. The host app passes in
 * what it already has (a message it shows, a link a member taps) and shows the answer in its
 * own branding.
 *
 * Nothing runs in the background: no services, timers, wake locks or sockets. Network calls
 * happen only when the host calls a method that needs them; call those off the main thread.
 */
class SentinelSdk private constructor(
    private val context: Context,
    val config: Config,
    val engine: SentinelEngine,
) {
    /**
     * @param institution the host institution's registry id.
     * @param rootJson the registry root public key (pinned in the host app).
     * @param registryJson a signed registry release bundled with the host app; newer ones come
     *   from [updateRegistry].
     * @param service the Sentinel service (or the institution's own service base, ending in
     *   `/v1`) that member requests go to; null to send straight to the institution's service
     *   next to its beacon.
     */
    data class Config(
        val institution: String,
        val rootJson: String,
        val registryJson: String,
        val service: String? = null,
        val mode: String = "balanced",
    )

    companion object {
        private const val STATE = "sentinel-sdk-state.json"

        fun now(): ULong = (System.currentTimeMillis() / 1000).toULong()

        /**
         * Start the engine, resuming saved state (rollback and replay protection survive a
         * restart). Saved state that is refused (an older registry) is kept on disk, and the
         * engine starts on the bundled release.
         */
        fun start(context: Context, config: Config): SentinelSdk {
            val app = context.applicationContext
            val saved = runCatching { File(app.noBackupFilesDir, STATE).readText() }.getOrNull()
            val engine = saved?.let {
                runCatching { SentinelEngine.resume(config.rootJson, config.registryJson, it, config.mode, now()) }.getOrNull()
            } ?: SentinelEngine(config.rootJson, config.registryJson, config.mode, now())
            return SentinelSdk(app, config, engine)
        }

        /**
         * Development and sample apps only: the SDK on the fictional sample registry (Harbor
         * Financial, Summit Card, Lakeside Pay), with no saved state. Never ship this.
         */
        fun sample(context: Context): SentinelSdk =
            SentinelSdk(context.applicationContext, Config("harbor-financial", "", ""), SentinelEngine.sample("balanced", now()))
    }

    /** Save rollback and replay state; call after checks (the SDK also does after enroll). */
    @Synchronized
    fun save() {
        runCatching {
            val tmp = File(context.noBackupFilesDir, "$STATE.tmp")
            tmp.writeText(engine.durableState())
            tmp.renameTo(File(context.noBackupFilesDir, STATE))
        }
    }

    /**
     * Check a message, email or call the host app shows (JSON item: channel, from, body,
     * evidence). Returns the engine outcome JSON: decision, tier, institution, safe route.
     */
    fun check(itemJson: String): String = engine.receive(itemJson, now()).also { save() }

    /**
     * Check a link before the member opens it (Link Guard): the action outcome JSON, whose
     * `intervention` is `hold`, `warn` or none. A link that continues a scam seen earlier on
     * this phone is held.
     */
    fun checkLink(url: String): String =
        engine.checkAction(JSONObject().put("kind", "open-link").put("target", url).toString(), now())

    /** Enroll this member with the host institution from its enrollment link. */
    fun enroll(enrollmentUri: String): String {
        val id = engine.enrollFromUri(enrollmentUri)
        save()
        return id
    }

    /** Two-way safe code: the code an agent read out to the member (docs/SAFE-CODE.md). */
    fun checkSafeCode(code: String): String = engine.checkSafeCode(config.institution, code, now())

    /**
     * Change order 13: ask before sending money. Returns `{"caution": bool, "signals": [...]}`
     * with signals from a fixed list (`payee-flagged`, `call-in-progress`,
     * `remote-control-active`) and nothing else: no message, number, name or time. The payee
     * is checked against what this SDK has seen on this phone; "call in progress" is the
     * platform's yes or no (audio mode, no permission needed). Pass [deviceSnapshotJson] if
     * the host app collects a device safety snapshot, to add the remote-access check.
     */
    fun transferCheck(payee: String, deviceSnapshotJson: String? = null): String =
        engine.transferCheck(payee, deviceSnapshotJson ?: callSnapshot(), now())

    /** The platform's call state only, as a device safety snapshot. */
    internal fun callSnapshot(): String {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? android.media.AudioManager
            ?: return ""
        val inCall = am.mode == android.media.AudioManager.MODE_IN_CALL || am.mode == android.media.AudioManager.MODE_IN_COMMUNICATION
        return JSONObject().put("platform", "android").put("call_active", inCall).toString()
    }

    /** Hang up and call the verified number: the registry's routes, enrolled first. */
    fun panicRoutes(): String = engine.panicRoutes()

    /** A newer signed registry release; an older one is refused. */
    fun updateRegistry(registryJson: String) {
        engine.updateRegistry(registryJson, now())
        save()
    }

    /** Caller verification for this institution (docs/CALLER-VERIFICATION.md). */
    val callerVerification: CallerVerification by lazy { CallerVerification(context, this) }

    /** POST a member request; returns the HTTP status or -1. */
    internal fun post(relayPath: String, suffix: String, body: String): Int = try {
        val base = config.service?.trimEnd('/')
        val url = if (base != null) {
            "$base$relayPath/${config.institution}"
        } else {
            val beacon = JSONObject(engine.beaconUrls()).optString(config.institution)
            if (!beacon.endsWith("/beacon")) null else beacon.removeSuffix("/beacon") + suffix
        }
        if (url == null) -1 else {
            val c = URL(url).openConnection() as HttpURLConnection
            c.requestMethod = "POST"
            c.connectTimeout = 5000
            c.readTimeout = 5000
            c.doOutput = true
            c.setRequestProperty("content-type", "application/json")
            c.outputStream.use { it.write(body.toByteArray()) }
            c.responseCode
        }
    } catch (e: Exception) {
        -1
    }
}
