package com.serein.app.data.security

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface CryptoBox {
    fun encrypt(plaintext: ByteArray): ByteArray
    fun decrypt(payload: ByteArray): ByteArray
    fun deleteKey()
}

interface KeyValueStore {
    fun getString(key: String): String?
    fun putString(key: String, value: String)
    fun remove(key: String)
}

class SharedPreferencesKeyValueStore(
    private val prefs: SharedPreferences
) : KeyValueStore {
    override fun getString(key: String): String? = prefs.getString(key, null)

    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }

    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }

    companion object {
        private const val PREFS_NAME = "serein_secure_tokens"

        fun create(context: Context): SharedPreferencesKeyValueStore {
            val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return SharedPreferencesKeyValueStore(prefs)
        }
    }
}

class AndroidKeystoreCryptoBox(
    private val keyAlias: String = DEFAULT_ALIAS
) : CryptoBox {

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        require(iv.size == IV_SIZE_BYTES) { "Unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(IV_SIZE_BYTES + ciphertext.size).apply {
            System.arraycopy(iv, 0, this, 0, IV_SIZE_BYTES)
            System.arraycopy(ciphertext, 0, this, IV_SIZE_BYTES, ciphertext.size)
        }
    }

    override fun decrypt(payload: ByteArray): ByteArray {
        require(payload.size > IV_SIZE_BYTES) { "Ciphertext payload too short" }
        val iv = payload.copyOfRange(0, IV_SIZE_BYTES)
        val ciphertext = payload.copyOfRange(IV_SIZE_BYTES, payload.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_SIZE_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    override fun deleteKey() {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(keyAlias)) {
            ks.deleteEntry(keyAlias)
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val DEFAULT_ALIAS = "serein_refresh_token_aes256_v1"
        private const val KEY_SIZE_BITS = 256
        private const val IV_SIZE_BYTES = 12
        private const val TAG_SIZE_BITS = 128
    }
}

/**
 * Stores the short-lived access token exclusively in volatile memory and persists the refresh token
 * encrypted with AES-256-GCM in private app storage.
 */
class TokenStore(
    private val prefs: KeyValueStore,
    private val cryptoBox: CryptoBox
) {
    private val lock = Any()

    @Volatile
    private var accessToken: String? = null

    fun saveTokens(accessToken: String, refreshToken: String) {
        synchronized(lock) {
            val encrypted = cryptoBox.encrypt(refreshToken.toByteArray(Charsets.UTF_8))
            val encoded = Base64.getEncoder().encodeToString(encrypted)
            prefs.putString(KEY_REFRESH_CIPHERTEXT, encoded)
            this.accessToken = accessToken
        }
    }

    fun getAccessToken(): String? = accessToken

    fun getRefreshToken(): String? {
        synchronized(lock) {
            val encoded = prefs.getString(KEY_REFRESH_CIPHERTEXT) ?: return null
            return try {
                val payload = Base64.getDecoder().decode(encoded)
                val plain = cryptoBox.decrypt(payload)
                String(plain, Charsets.UTF_8).also { plain.fill(0) }
            } catch (_: Exception) {
                // Fail closed on corrupted or tampered ciphertext.
                clearLocked()
                null
            }
        }
    }

    fun hasRefreshToken(): Boolean = prefs.getString(KEY_REFRESH_CIPHERTEXT) != null

    fun clear() {
        synchronized(lock) {
            clearLocked()
        }
    }

    private fun clearLocked() {
        accessToken = null
        prefs.remove(KEY_REFRESH_CIPHERTEXT)
    }

    companion object {
        private const val KEY_REFRESH_CIPHERTEXT = "rt_enc"

        fun create(context: Context): TokenStore {
            return TokenStore(
                prefs = SharedPreferencesKeyValueStore.create(context),
                cryptoBox = AndroidKeystoreCryptoBox()
            )
        }
    }
}
