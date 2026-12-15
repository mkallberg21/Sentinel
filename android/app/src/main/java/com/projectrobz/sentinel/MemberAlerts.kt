package com.projectrobz.sentinel

import java.net.HttpURLConnection
import java.net.URL
import org.json.JSONArray
import org.json.JSONObject

/**
 * Member alerts for the institution's fraud team (docs/MEMBER-ALERTS.md): "is this really
 * you?" during a call and "I think I've been scammed". The alert carries no message, number
 * or name; the institution finds the member from a tag that only it can match. Sent through
 * the Sentinel service (and the oblivious relay) when one is set, else straight to the
 * institution's service. One request, only when the member taps; nothing runs in the
 * background. Call off the main thread.
 */
object MemberAlerts {
    /** What the app tells the member afterwards. */
    fun send(app: SentinelApp, institution: String, kind: String): String {
        val name = nameOf(app, institution)
        val phone = phoneOf(app, institution)
        val body = try {
            app.engine.askRequest(institution, kind, nowSecs())
        } catch (e: Exception) {
            return "You have not set up $name in Sentinel, so Sentinel cannot reach its fraud team. Call $phone."
        }
        val status = try {
            if (ShopCheck.relay(app).isNotEmpty() || ShopCheck.oblivious(app).isNotEmpty()) {
                ShopCheck.call(app, "POST", "/v1/ask/$institution", body)?.first ?: -1
            } else {
                val beacon = JSONObject(app.engine.beaconUrls()).optString(institution)
                if (!beacon.endsWith("/beacon")) -1 else {
                    val c = URL(beacon.removeSuffix("/beacon") + "/ask").openConnection() as HttpURLConnection
                    c.requestMethod = "POST"
                    c.connectTimeout = 5000
                    c.readTimeout = 5000
                    c.doOutput = true
                    c.setRequestProperty("content-type", "application/json")
                    c.outputStream.use { it.write(body.toByteArray()) }
                    c.responseCode
                }
            }
        } catch (e: Exception) {
            -1
        }
        // caregiver mode: the person's guardians are told too, whether or not the fraud team
        // could be reached (only the kind and the minute; never which institution)
        Guardian.memberAlert(app, kind)
        return message(name, phone, kind, status)
    }

    fun message(name: String, phone: String, kind: String, status: Int): String = when {
        status == 200 && kind == "is-this-you" ->
            "$name's fraud team has been told you asked. Hang up and call $phone; do not stay on the line."
        status == 200 ->
            "$name's fraud team has been told. Call $phone now so they can help you lock your accounts."
        status == 429 -> "You have sent several alerts in the last hour. Call $name on $phone."
        else -> "Sentinel could not reach $name's fraud team. Call $phone."
    }

    private fun route(app: SentinelApp, institution: String): JSONObject? {
        val a = JSONArray(app.engine.panicRoutes())
        return (0 until a.length()).map { a.getJSONObject(it) }.firstOrNull { it.getString("id") == institution }
    }

    fun nameOf(app: SentinelApp, institution: String): String = route(app, institution)?.getString("name") ?: institution

    fun phoneOf(app: SentinelApp, institution: String): String =
        route(app, institution)?.getString("phone")?.ifEmpty { null } ?: "the number on your card"
}
