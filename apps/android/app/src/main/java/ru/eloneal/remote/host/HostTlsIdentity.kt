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
 * Separate, stable Ed25519 TLS identity, never reused as registration key.
 *
 * The 32-byte TLS signing seed and its registration-public-key binding are
 * AES-GCM encrypted with an AndroidKeyStore-managed AES key. Cryptographic
 * Ed25519 signing itself runs in software; do not describe the Ed25519
 * private key as hardware-backed. No secret is included in app UI/JSON.
 */
internal class HostTlsIdentity(context: Context) {
    private val preferences = context.applicationContext.getSharedPreferences(
        "eloneal-android-host-tls-identity-v1", Context.MODE_PRIVATE,
    )

    fun <T> withKey(registrationPublic: ByteArray, block: (Ed25519PrivateKeyParameters) -> T): T =
        synchronized(lock) {
            require(registrationPublic.size == 32 && registrationPublic.any { it.toInt() != 0 }) {
                "Invalid registration public key"
            }
            val seed = loadOrCreate(registrationPublic)
            try {
                block(Ed25519PrivateKeyParameters(seed, 0))
            } finally {
                seed.fill(0)
            }
        }

    private fun loadOrCreate(registrationPublic: ByteArray): ByteArray {
        val existing = preferences.getString(ENCRYPTED, null)
        val wrappingKey = aesKey(existing != null)
        if (existing != null) {
            val blob = Base64.decode(existing, Base64.NO_WRAP)
            require(blob.size == 12 + 64 + 16) { "Invalid stored TLS identity" }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(128, blob.copyOfRange(0, 12)))
            cipher.updateAAD(DOMAIN)
            val plain = cipher.doFinal(blob.copyOfRange(12, blob.size))
            try {
                require(plain.size == 64 &&
                    plain.copyOfRange(0, 32).contentEquals(registrationPublic)) {
                    "TLS identity belongs to a different registration"
                }
                return plain.copyOfRange(32, 64)
            } finally {
                plain.fill(0)
            }
        }

        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val plain = registrationPublic + seed
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrappingKey)
            cipher.updateAAD(DOMAIN)
            val iv = cipher.iv
            check(iv.size == 12) { "Unexpected Keystore AES-GCM IV" }
            val blob = iv + cipher.doFinal(plain)
            check(preferences.edit()
                .putString(ENCRYPTED, Base64.encodeToString(blob, Base64.NO_WRAP))
                .commit()) { "TLS identity could not be stored" }
            return seed
        } catch (e: Exception) {
            seed.fill(0)
            throw e
        } finally {
            plain.fill(0)
        }
    }

    private fun aesKey(exists: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        val key = store.getKey(KEY_ALIAS, null)
        if (key != null) return key as? SecretKey
            ?: error("Invalid TLS identity encryption key")
        check(!exists) { "TLS identity Keystore key is missing; existing TLS identity preserved" }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return generator.generateKey()
    }

    companion object {
        private val lock = Any()
        private val DOMAIN = "EloneAlRemote/AndroidHost/TLS-identity-v1".toByteArray(Charsets.UTF_8)
        private const val KEY_ALIAS = "ru.eloneal.remote.host.tls-seed-aes-v1"
        private const val ENCRYPTED = "encrypted_tls_seed_and_registration_public"
    }
}
