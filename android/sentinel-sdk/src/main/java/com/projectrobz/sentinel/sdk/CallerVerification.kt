package com.projectrobz.sentinel.sdk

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
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.json.JSONObject

/**
 * Caller verification in the host institution's app (docs/CALLER-VERIFICATION.md): the
 * member proves to the institution's contact center that they hold this phone. One P-256 key
 * in Android Keystore (StrongBox when present), usable for 30 seconds after the member's
 * biometric or PIN. Register right after enrollment so the cooling period starts then.
 */
class CallerVerification internal constructor(private val context: Context, private val sdk: SentinelSdk) {
    private val institution = sdk.config.institution
    private val prefs = context.getSharedPreferences("sentinel-sdk-caller-verification", Context.MODE_PRIVATE)

    /** Whether this phone's key is registered with the institution. */
    val registered: Boolean get() = prefs.getBoolean(institution, false)

    /** A screen lock is required: the key can only be used after the member unlocks it. */
    fun canUse(): Boolean = context.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    private companion object {
        const val STORE = "AndroidKeyStore"
        fun alias(institution: String) = "sentinel-sdk-member-$institution"
    }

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

    /** Make and register this phone's key. True when registered. Call off the main thread. */
    fun register(): Boolean {
        if (!canUse()) return false
        return try {
            val (pub, priv) = ensureKey(institution)
            val body = sdk.engine.memberKeyRequest(institution, sec1Hex(pub), inHardware(priv), SentinelSdk.now())
            val ok = sdk.post("/v1/member-key", "/member-key", body) == 200
            if (ok) prefs.edit().putBoolean(institution, true).apply()
            ok
        } catch (e: Exception) {
            false
        }
    }

    /** Forget the key (the member leaves). */
    fun forget() {
        runCatching { keyStore().deleteEntry(alias(institution)) }
        prefs.edit().remove(institution).apply()
    }

    /**
     * Answer the code an agent read out: `decision` is `approve`, `deny` or `they-called-me`.
     * Approve asks for the biometric or PIN first. `done` gets the HTTP status (200 sent, 404
     * no open request with that code, 403 not matched, 429 too many tries, -1 not sent) on a
     * background thread.
     */
    fun answer(activity: Activity, code: String, decision: String, done: (Int) -> Unit) {
        if (decision != "approve") {
            kotlin.concurrent.thread { done(send(code, decision)) }
            return
        }
        val b = BiometricPrompt.Builder(activity).setTitle("Confirm it is you on the call")
        allowPinToo(b)
        b.build().authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                kotlin.concurrent.thread { done(send(code, decision)) }
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                done(-1)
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

    private fun send(code: String, decision: String): Int {
        if (!registered && !register()) return 403
        return try {
            val (pub, priv) = ensureKey(institution)
            val made = JSONObject(sdk.engine.memberAnswerBody(institution, code, decision, sec1Hex(pub), SentinelSdk.now()))
            val toSign = made.getString("signing_bytes").chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val s = java.security.Signature.getInstance("SHA256withECDSA")
            s.initSign(priv)
            s.update(toSign)
            val der = s.sign().joinToString("") { "%02x".format(it) }
            sdk.post("/v1/member-verify/answer", "/member-verify/answer", sdk.engine.memberAnswerSeal(made.getJSONObject("body").toString(), der))
        } catch (e: Exception) {
            -1
        }
    }
}
