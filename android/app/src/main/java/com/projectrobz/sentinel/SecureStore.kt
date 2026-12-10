package com.projectrobz.sentinel

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Secrets at rest (enrollment links, guardian keys, the report key): AES-256-GCM with a key
 * held in the Android Keystore, which never leaves it (hardware-backed where the phone has
 * it). The ciphertext sits in app-private, no-backup storage. A value copied to another
 * phone, or read from a backup, cannot be decrypted.
 */
object SecureStore {
    private const val ALIAS = "sentinel-secure-store-v1"
    private const val PREFIX = "k1:"

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return g.generateKey()
    }

    private fun prefs(c: Context) = c.getSharedPreferences("secure", Context.MODE_PRIVATE)

    fun encrypt(plain: String, name: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(name.toByteArray())
        val ct = cipher.doFinal(plain.toByteArray())
        return PREFIX + Base64.encodeToString(cipher.iv + ct, Base64.NO_WRAP)
    }

    fun decrypt(stored: String, name: String): String? = runCatching {
        require(stored.startsWith(PREFIX))
        val b = Base64.decode(stored.removePrefix(PREFIX), Base64.NO_WRAP)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, b, 0, 12))
        cipher.updateAAD(name.toByteArray())
        String(cipher.doFinal(b, 12, b.size - 12))
    }.getOrNull()

    fun get(c: Context, name: String): String? = prefs(c).getString(name, null)?.let { decrypt(it, name) }

    fun put(c: Context, name: String, value: String?) {
        val e = prefs(c).edit()
        if (value == null) e.remove(name) else e.putString(name, encrypt(value, name))
        e.commit()
    }

    /** The raw stored form, for tests that check nothing readable is on disk. */
    fun stored(c: Context, name: String): String? = prefs(c).getString(name, null)
}
