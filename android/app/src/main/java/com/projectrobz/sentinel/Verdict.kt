package com.projectrobz.sentinel

import org.json.JSONArray
import org.json.JSONObject

/** Builds the JSON the engine expects. Call as late as possible and drop the result. */
object Items {
    fun message(channel: String, from: String, body: String, stir: String? = null, stirFailed: Boolean = false): String {
        val o = JSONObject()
        o.put("channel", channel)
        o.put("from", from)
        o.put("body", body)
        if (stir != null || stirFailed) {
            val e = JSONObject()
            if (stir != null) e.put("stir", stir)
            if (stirFailed) e.put("stir_failed", true)
            o.put("evidence", e)
        }
        return o.toString()
    }

    fun action(kind: String, target: String): String =
        JSONObject().put("kind", kind).put("target", target).toString()

    /** A shared text that is a single link is checked as "about to open this link". */
    fun looksLikeLink(text: String): Boolean {
        val t = text.trim()
        return !t.contains(' ') && (t.startsWith("http://") || t.startsWith("https://") || t.startsWith("www."))
    }
}

/** What the app shows. Built from the engine's outcome JSON. */
data class Verdict(
    val decision: String,
    val tier: String,
    val institution: String?,
    val reasons: List<String>,
    val safePhone: String?,
    val safeUrl: String?,
    val risk: String,
    val guardianAlert: Boolean,
    val erased: Boolean,
    /** The institution's automated assistant, when it proved it sent this. */
    val agent: String? = null,
) {
    val headline: String
        get() = when (decision) {
            "deliver-verified" -> if (agent != null) "Verified ${institution ?: "institution"} assistant ($agent)" else "Verified: ${institution ?: "sender"}"
            "deliver" -> "No problems found"
            "warn" -> if (institution != null) "Caution: this claims to be $institution and is not proven" else "Caution: risky pattern"
            "quarantine" -> "Blocked: this is not ${institution ?: "who it claims to be"}"
            "block" -> "Call blocked: not ${institution ?: "who it claims to be"}"
            "silence" -> "Silenced (Fortress mode)"
            "hold" -> "Held: could not be checked"
            // actions
            "allow" -> "Looks safe"
            else -> decision
        }

    val detail: String
        get() {
            val parts = mutableListOf<String>()
            if (reasons.isNotEmpty()) parts.add(reasons.joinToString("; ") { reasonText(it) })
            if (safePhone != null) parts.add("Contact ${institution ?: "them"} at $safePhone or $safeUrl")
            if (risk == "high") parts.add("This matches a scam pattern across your calls, texts and links")
            return parts.joinToString(". ")
        }

    companion object {
        fun reasonText(code: String): String = when (code) {
            "sender-number-not-theirs" -> "sent from a number they do not use"
            "sender-domain-not-theirs" -> "sent from an address they do not use"
            "link-not-theirs" -> "the link goes to a site they do not own"
            "callback-not-theirs" -> "the number to call is not theirs"
            "proven-someone-else" -> "it is provably from someone else"
            "beacon-denied" -> "they confirmed they did not contact you"
            "pass-refused" -> "its Sender Pass is invalid or reused"
            "own-domain-failed-dmarc" -> "their own email system says they did not send it"
            "carrier-says-spoofed" -> "your phone carrier says this caller ID was faked"
            "unproven-agent-claim" -> "it claims to be their automated assistant and cannot prove it"
            "agent-out-of-scope" -> "their assistant is asking for something it is never allowed to ask for"
            else -> code
        }

        private fun strings(a: JSONArray?): List<String> =
            if (a == null) emptyList() else List(a.length()) { a.getString(it) }

        fun fromItem(json: String): Verdict {
            val o = JSONObject(json)
            val route = o.optJSONObject("safe_route")
            return Verdict(
                decision = o.getString("decision"),
                tier = o.getString("tier"),
                institution = o.optString("institution").takeIf { !o.isNull("institution") },
                reasons = strings(o.optJSONArray("contradictions")),
                safePhone = route?.optString("phone"),
                safeUrl = route?.optString("url"),
                risk = o.getJSONObject("chain").getString("risk"),
                guardianAlert = o.optBoolean("guardian_alert"),
                erased = o.getJSONObject("receipt").getJSONObject("report").getBoolean("verified"),
                agent = o.optString("agent").takeIf { o.has("agent") && !o.isNull("agent") },
            )
        }

        fun fromAction(json: String): Verdict {
            val o = JSONObject(json)
            val route = o.optJSONObject("safe_route")
            val i = o.getString("intervention")
            return Verdict(
                decision = if (i == "hold") "quarantine" else i,
                tier = o.getString("tier"),
                institution = o.optString("institution").takeIf { !o.isNull("institution") },
                reasons = emptyList(),
                safePhone = route?.optString("phone"),
                safeUrl = route?.optString("url"),
                risk = o.getJSONObject("chain").getString("risk"),
                guardianAlert = o.optBoolean("guardian_alert"),
                erased = o.getJSONObject("receipt").getJSONObject("report").getBoolean("verified"),
            )
        }
    }
}
