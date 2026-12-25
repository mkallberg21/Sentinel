package com.projectrobz.sentinel

import android.app.Activity
import android.app.KeyguardManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.json.JSONObject

/**
 * Caller verification (docs/CALLER-VERIFICATION.md): the member proves to their institution's
 * contact center that they hold this phone.
 *
 * One P-256 key per institution lives in Android Keystore (StrongBox when the phone has it),
 * cannot be copied out, and can sign only within 30 seconds of the member's biometric or PIN.
 * Separate keys per institution, so two institutions cannot link the same member by key. The
 * key is registered right after enrollment, so its 72-hour cooling period starts then. Nothing
 * runs in the background: one request at enrollment, one per answer. Network calls go through
 * the Sentinel service (and the oblivious relay) when one is set; call them off the main thread.
 */
object CallerVerification {
    private const val STORE = "AndroidKeyStore"
    private fun alias(institution: String) = "sentinel-member-$institution"
    private fun prefs(c: Context) = c.getSharedPreferences("caller-verification", Context.MODE_PRIVATE)

    fun registered(c: Context, institution: String): Boolean = prefs(c).getBoolean(institution, false)

    /** A screen lock is required: the key can only be used after the member unlocks it. */
    fun canUse(c: Context): Boolean = c.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private fun keyStore() = KeyStore.getInstance(STORE).apply { load(null) }

    @Suppress("DEPRECATION")
    private fun spec(institution: String, strongBox: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias(institution), KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            b.setUserAuthenticationParameters(30, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            b.setUserAuthenticationValidityDurationSeconds(30)
        }
        if (strongBox) b.setIsStrongBoxBacked(true)
        return b.build()
    }

    /** The key for this institution, made on first use (StrongBox first, then the TEE). */
    private fun ensureKey(institution: String): Pair<ECPublicKey, PrivateKey> {
        val ks = keyStore()
        if (!ks.containsAlias(alias(institution))) {
            val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
            try {
                g.initialize(spec(institution, true))
                g.generateKeyPair()
            } catch (e: Exception) {
                g.initialize(spec(institution, false))
                g.generateKeyPair()
            }
        }
        val pub = ks.getCertificate(alias(institution)).publicKey as ECPublicKey
        val priv = ks.getKey(alias(institution), null) as PrivateKey
        return pub to priv
    }

    /** Compressed SEC1: 02 or 03 by the parity of y, then x in 32 bytes. */
    fun sec1Hex(k: ECPublicKey): String {
        fun bytes32(v: BigInteger): ByteArray {
            val b = v.toByteArray()
            return when {
                b.size == 32 -> b
                b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
                else -> ByteArray(32 - b.size) + b
            }
        }
        val prefix = if (k.w.affineY.testBit(0)) 3 else 2
        return (byteArrayOf(prefix.toByte()) + bytes32(k.w.affineX)).joinToString("") { "%02x".format(it) }
    }

    @Suppress("DEPRECATION")
    private fun inHardware(k: PrivateKey): Boolean = try {
        val info = KeyFactory.getInstance(k.algorithm, STORE).getKeySpec(k, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= 31) {
            info.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
                info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
        } else {
            info.isInsideSecureHardware
        }
    } catch (e: Exception) {
        false
    }

    /** Make and register this phone's key with an enrolled institution. True when registered. */
    fun register(app: SentinelApp, institution: String): Boolean {
        if (!canUse(app)) return false
        return try {
            val (pub, priv) = ensureKey(institution)
            val body = app.engine.memberKeyRequest(institution, sec1Hex(pub), inHardware(priv), nowSecs())
            val ok = post(app, institution, "/v1/member-key", "/member-key", body) == 200
            if (ok) prefs(app).edit().putBoolean(institution, true).apply()
            ok
        } catch (e: Exception) {
            false
        }
    }

    /** Forget the key (unenrollment). */
    fun forget(c: Context, institution: String) {
        runCatching { keyStore().deleteEntry(alias(institution)) }
        prefs(c).edit().remove(institution).apply()
    }

    /**
     * Ask for the biometric or PIN, then [answer]. `done` gets the text to show; it is called on
     * a background thread.
     */
    fun confirmAndAnswer(activity: Activity, app: SentinelApp, institution: String, code: String, decision: String, done: (String) -> Unit) {
        if (decision != "approve") {
            // denying needs no unlock: it can only make the caller fail
            kotlin.concurrent.thread { done(answer(app, institution, code, decision)) }
            return
        }
        val name = MemberAlerts.nameOf(app, institution)
        val b = BiometricPrompt.Builder(activity)
            .setTitle("Confirm it is you calling $name")
            .setSubtitle("Only if you called $name yourself just now")
        allowPinToo(b)
        b.build().authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                kotlin.concurrent.thread { done(answer(app, institution, code, decision)) }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                done("Not sent: the phone was not unlocked.")
            }
        })
    }

    @Suppress("DEPRECATION")
    private fun allowPinToo(b: BiometricPrompt.Builder) {
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
        } else {
            b.setDeviceCredentialAllowed(true)
        }
    }

    /** Sign and send the answer. Call off the main thread, after the unlock for "approve". */
    fun answer(app: SentinelApp, institution: String, code: String, decision: String): String {
        val name = MemberAlerts.nameOf(app, institution)
        val phone = MemberAlerts.phoneOf(app, institution)
        if (!registered(app, institution) && !register(app, institution)) {
            return "This phone is not set up to confirm calls with $name yet. Tell the agent, or hang up and call $phone."
        }
        val status = try {
            val (pub, priv) = ensureKey(institution)
            val made = JSONObject(app.engine.memberAnswerBody(institution, code, decision, sec1Hex(pub), nowSecs()))
            val toSign = made.getString("signing_bytes").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val s = java.security.Signature.getInstance("SHA256withECDSA")
            s.initSign(priv)
            s.update(toSign)
            val der = s.sign().joinToString("") { "%02x".format(it) }
            val sealed = app.engine.memberAnswerSeal(made.getJSONObject("body").toString(), der)
            post(app, institution, "/v1/member-verify/answer", "/member-verify/answer", sealed)
        } catch (e: Exception) {
            -1
        }
        return message(name, phone, decision, status)
    }

    fun message(name: String, phone: String, decision: String, status: Int): String = when {
        status == 200 && decision == "approve" -> "Sent: $name's agent now sees that you are on the line."
        status == 200 && decision == "they-called-me" ->
            "Sent: $name has been told someone called you. Hang up now and call $phone."
        status == 200 -> "Sent: $name's agent now sees this was not you. Hang up and call $phone."
        status == 404 -> "$name has no open request with that code. Check the six digits with the agent."
        status == 403 -> "$name could not match this phone. Hang up and call $phone."
        status == 429 -> "Too many tries this hour. Hang up and call $phone."
        else -> "Sentinel could not reach $name. Hang up and call $phone."
    }

    private fun post(app: SentinelApp, institution: String, relayPath: String, suffix: String, body: String): Int =
        try {
            if (ShopCheck.relay(app).isNotEmpty() || ShopCheck.oblivious(app).isNotEmpty()) {
                ShopCheck.call(app, "POST", "$relayPath/$institution", body)?.first ?: -1
            } else {
                val beacon = JSONObject(app.engine.beaconUrls()).optString(institution)
                if (!beacon.endsWith("/beacon")) -1 else {
                    val c = URL(beacon.removeSuffix("/beacon") + suffix).openConnection() as HttpURLConnection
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
}
