package com.projectrobz.sentinel

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.media.AudioManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import org.json.JSONArray
import org.json.JSONObject
import uniffi.sentinel_ffi.breachCheck
import uniffi.sentinel_ffi.breachPrefix
import uniffi.sentinel_ffi.exposureCheck
import uniffi.sentinel_ffi.exposurePrefix
import java.io.File
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Device safety scan: collects facts about this phone (never messages, contacts or files)
 * and hands them to the shared scanner (sentinel-shield). Runs only when asked or when the
 * app opens; no background work.
 *
 * Which apps are visible: the remote-access catalogue (listed in the manifest's `<queries>`),
 * and apps that offer an accessibility service, a notification listener, an SMS receiver or
 * device administration (`<queries>` intents), which are the powers banking malware uses.
 * No "see all apps" permission is needed.
 */
object DeviceScan {
    /** Installers that are app stores; anything else (a file manager, a browser, adb) is sideloaded. */
    private val STORES = setOf(
        "com.android.vending", "com.google.android.feedback", "com.amazon.venezia",
        "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.mipicks",
        "com.xiaomi.market", "com.oppo.market", "com.heytap.market", "com.vivo.appstore",
    )

    /** This app's screen is being recorded or shared (Android 15+ callback, set by MainActivity). */
    @Volatile var screenShared: Boolean? = null

    private class AppFacts(val id: String) {
        var accessibility = false
        var notificationListener = false
        var deviceAdmin = false
        var readsSms = false
    }

    /**
     * Remote-access tool ids: built in, plus any the current signed registry release adds.
     * Added tools that are not in the manifest's `<queries>` are still seen once they hold an
     * accessibility service (the manifest asks to see those apps), which is when they can
     * control the phone; merely installed, they stay invisible until the next app release.
     */
    private fun remoteIds(c: Context): Set<String> = (c.applicationContext as SentinelApp).engine.remoteAccessAndroidIds().toSet()

    fun snapshot(c: Context): JSONObject {
        val pm = c.packageManager
        val remote = remoteIds(c)
        val facts = HashMap<String, AppFacts>()
        fun of(p: String) = facts.getOrPut(p) { AppFacts(p) }

        val am = c.getSystemService(AccessibilityManager::class.java)
        am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            ?.forEach { of(it.resolveInfo.serviceInfo.packageName).accessibility = true }
        Settings.Secure.getString(c.contentResolver, "enabled_notification_listeners")
            ?.split(':')?.mapNotNull { it.substringBefore('/').takeIf { p -> p.isNotBlank() } }
            ?.forEach { of(it).notificationListener = true }
        c.getSystemService(DevicePolicyManager::class.java)?.activeAdmins?.forEach { of(it.packageName).deviceAdmin = true }
        pm.queryBroadcastReceivers(Intent("android.provider.Telephony.SMS_RECEIVED"), 0)
            .forEach { of(it.activityInfo.packageName).readsSms = pm.checkPermission("android.permission.RECEIVE_SMS", it.activityInfo.packageName) == PackageManager.PERMISSION_GRANTED }
        for (id in remote) {
            if (installed(pm, id)) of(id)
        }
        facts.remove(c.packageName)

        val apps = JSONArray()
        for (f in facts.values) {
            val info = try { pm.getApplicationInfo(f.id, 0) } catch (e: Exception) { continue }
            val system = info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (system && !f.readsSms) continue
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(f.id).installingPackageName
                else @Suppress("DEPRECATION") pm.getInstallerPackageName(f.id)
            } catch (e: Exception) { null }
            val catalogued = f.id in remote
            apps.put(JSONObject()
                .put("id", f.id)
                .put("label", pm.getApplicationLabel(info).toString())
                .put("sideloaded", !system && installer !in STORES)
                .put("accessibility", f.accessibility)
                .put("notification_listener", f.notificationListener)
                .put("device_admin", f.deviceAdmin)
                .put("reads_sms", f.readsSms)
                .put("overlay", canOverlay(c, info))
                // a remote-access app with its accessibility service on can control the phone now
                .put("running", catalogued && f.accessibility))
        }

        val s = JSONObject().put("platform", "android").put("apps", apps)
        patchAgeDays()?.let { s.put("security_patch_age_days", it) }
        c.getSystemService(KeyguardManager::class.java)?.let { s.put("screen_lock", it.isDeviceSecure) }
        s.put("rooted", rooted())
        s.put("developer_options", Settings.Global.getInt(c.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
        s.put("usb_debugging", Settings.Global.getInt(c.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1)
        c.getSystemService(AudioManager::class.java)?.let {
            s.put("call_active", it.mode == AudioManager.MODE_IN_CALL || it.mode == AudioManager.MODE_IN_COMMUNICATION)
        }
        screenShared?.let { s.put("screen_shared", it) }
        return s
    }

    /**
     * Remote-access tools that can control this phone right now (their accessibility service
     * is on), by name. One system call, cheap enough for the call screening deadline.
     */
    fun remoteControlNow(c: Context): List<String> {
        val ids = remoteIds(c)
        val am = c.getSystemService(AccessibilityManager::class.java) ?: return emptyList()
        return am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .map { it.resolveInfo.serviceInfo.packageName }
            .filter { it in ids }
            .distinct()
            .map { id -> try { c.packageManager.getApplicationLabel(c.packageManager.getApplicationInfo(id, 0)).toString() } catch (e: Exception) { id } }
    }

    /** Scan this phone. Call off the main thread. */
    fun scan(c: Context): JSONObject = JSONObject((c.applicationContext as SentinelApp).engine.shieldScan(snapshot(c).toString()))

    /** Has this password been in a data breach? Only 5 hash characters are sent. Off the main thread. */
    fun passwordCheck(app: Context, password: String): String {
        val prefix = breachPrefix(password)
        val (code, range) = ShopCheck.call(app, "GET", "/v1/breach/range/$prefix", null)
            ?: return "Could not check: set the Sentinel service address first."
        if (code != 200) return "Could not check: the service answered $code."
        return JSONObject(breachCheck(password, range)).getString("verdict")
    }

    /**
     * Change order 3: has this email address or phone number been in a data breach? Only
     * 6 of 64 hash characters are sent; the match is made here. Off the main thread.
     */
    fun exposureCheckOf(app: Context, kind: String, value: String): String {
        val prefix = try { exposurePrefix(kind, value) } catch (e: Exception) { return "That does not look like a valid ${if (kind == "email") "email address" else "phone number"}." }
        val (code, range) = ShopCheck.call(app, "GET", "/v1/exposure/range/$prefix", null)
            ?: return "Could not check: set the Sentinel service address first."
        if (code != 200) return "Could not check: the service answered $code."
        return JSONObject(exposureCheck(kind, value, range)).getString("verdict")
    }

    private fun installed(pm: PackageManager, id: String) = try {
        pm.getApplicationInfo(id, 0); true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    private fun canOverlay(c: Context, info: ApplicationInfo): Boolean = try {
        val ops = c.getSystemService(AppOpsManager::class.java)
        ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, info.uid, info.packageName) == AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) {
        false
    }

    private fun patchAgeDays(): Long? = try {
        ChronoUnit.DAYS.between(LocalDate.parse(Build.VERSION.SECURITY_PATCH), LocalDate.now()).coerceAtLeast(0)
    } catch (e: Exception) {
        null
    }

    /** Common root signs: an `su` binary on the path, or a build signed with test keys. */
    private fun rooted(): Boolean {
        val paths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk", "/data/adb/magisk")
        return paths.any { File(it).exists() } || Build.TAGS?.contains("test-keys") == true
    }
}
