package com.projectrobz.sentinel

/**
 * What a scanned QR code is, and where it goes:
 * - an institution enrollment link: enroll (after the same checks as a tapped link);
 * - a guardian pairing link: the pairing screen, which asks to confirm the code;
 * - a web link: Link check first ("quishing": QR codes on parking meters, parcels and
 *   letters that lead to fake payment pages), then the browser only if it is safe;
 * - anything else: checked as a message.
 */
object QrScan {
    enum class Kind { ENROLL, GUARDIAN, LINK, TEXT, EMPTY }

    fun classify(raw: String?): Kind {
        val t = raw?.trim().orEmpty()
        return when {
            t.isEmpty() -> Kind.EMPTY
            t.startsWith("sentinel://enroll") -> Kind.ENROLL
            t.startsWith("sentinel-guardian:") -> Kind.GUARDIAN
            t.startsWith("https://", ignoreCase = true) || t.startsWith("http://", ignoreCase = true) -> Kind.LINK
            t.startsWith("www.", ignoreCase = true) -> Kind.LINK
            else -> Kind.TEXT
        }
    }

    /** The link to check, with a scheme added to a bare www. address. */
    fun link(raw: String): String {
        val t = raw.trim()
        return if (t.startsWith("www.", ignoreCase = true)) "https://$t" else t
    }
}
