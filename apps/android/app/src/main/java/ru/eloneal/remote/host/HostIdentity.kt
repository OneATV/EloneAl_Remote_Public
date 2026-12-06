package ru.eloneal.remote.host

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Ed25519 registration seed, encrypted at rest using AndroidKeyStore AES-GCM.
 * No signing secret is exposed to the UI or sent to Relay.
 *
 * The Ed25519 operation is performed in software on a Keystore-unwrapped
 * seed; this does not claim that Ed25519 is hardware-backed. If the Keystore
 * key is lost, the previous identity is never silently replaced.
 */
internal class HostIdentity(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        "eloneal-android-host-identity-v1", Context.MODE_PRIVATE,
    )

    fun <T> withRegistrationKey(block: (Ed25519PrivateKeyParameters) -> T): T = synchronized(lock) {
        val seed = loadOrCreateSeed()
        try {
            block(Ed25519PrivateKeyParameters(seed, 0))
        } finally {
            seed.fill(0)
        }
    }

    private fun loadOrCreateSeed(): ByteArray {
        val encrypted = preferences.getString(CIPHERTEXT, null)
        val key = encryptionKey(encrypted != null)
        if (encrypted != null) {
            val bytes = Base64.decode(encrypted, Base64.NO_WRAP)
            require(bytes.size == 60) { "Stored device identity has an invalid length" }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
            cipher.updateAAD(DOMAIN)
            return cipher.doFinal(bytes.copyOfRange(12, bytes.size)).also {
                require(it.size == 32) { "Stored device identity is invalid" }
            }
        }

        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(DOMAIN)
            val iv = cipher.iv
            require(iv.size == 12) { "Unexpected AndroidKeyStore IV length" }
            val bytes = iv + cipher.doFinal(seed)
            check(preferences.edit()
                .putString(CIPHERTEXT, Base64.encodeToString(bytes, Base64.NO_WRAP))
                .commit()) { "Could not persist device identity" }
        } catch (e: Exception) {
            seed.fill(0)
            throw e
        }
        return seed
    }

    private fun encryptionKey(existingCiphertext: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        val found = store.getKey(KEY_ALIAS, null)
        if (found != null) return found as? SecretKey
            ?: throw IllegalStateException("Invalid Android identity encryption key")
        check(!existingCiphertext) {
            "Android Keystore identity key is missing. Existing registration was not replaced."
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private val lock = Any()
        private val DOMAIN = "EloneAlRemote/AndroidHost/registration-v1".toByteArray(Charsets.UTF_8)
        private const val KEY_ALIAS = "ru.eloneal.remote.host.registration-seed-aes-v1"
        private const val CIPHERTEXT = "encrypted_ed25519_seed_v1"
    }
}
