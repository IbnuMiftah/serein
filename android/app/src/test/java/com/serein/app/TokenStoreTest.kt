package com.serein.app

import com.serein.app.data.security.CryptoBox
import com.serein.app.data.security.KeyValueStore
import com.serein.app.data.security.TokenStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class InMemoryKeyValueStore : KeyValueStore {
    val map = mutableMapOf<String, String>()

    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }

    override fun remove(key: String) {
        map.remove(key)
    }
}

class JvmAesGcmCryptoBox : CryptoBox {
    private val rng = SecureRandom()
    private var key: SecretKey? = generateKey()

    override fun encrypt(plaintext: ByteArray): ByteArray {
        val activeKey = key ?: error("Key deleted")
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, activeKey, GCMParameterSpec(128, iv))
        val ct = cipher.doFinal(plaintext)
        return ByteArray(iv.size + ct.size).apply {
            System.arraycopy(iv, 0, this, 0, iv.size)
            System.arraycopy(ct, 0, this, iv.size, ct.size)
        }
    }

    override fun decrypt(payload: ByteArray): ByteArray {
        val activeKey = key ?: error("Key deleted")
        require(payload.size > 12) { "Payload too short" }
        val iv = payload.copyOfRange(0, 12)
        val ct = payload.copyOfRange(12, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, activeKey, GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    override fun deleteKey() {
        key = null
    }

    private fun generateKey(): SecretKey {
        val gen = KeyGenerator.getInstance("AES")
        gen.init(256, rng)
        return gen.generateKey()
    }
}

class TokenStoreTest {

    @Test
    fun refreshTokenIsEncryptedAndAccessTokenIsMemoryOnly() {
        val prefs = InMemoryKeyValueStore()
        val crypto = JvmAesGcmCryptoBox()
        val store1 = TokenStore(prefs, crypto)

        val rawAccess = "eyJhbGciOiJFZERTQSJ9.memory-only-access.sig"
        val rawRefresh = "rt_opaque_secret_token_value_123456"

        store1.saveTokens(rawAccess, rawRefresh)

        assertEquals(rawAccess, store1.getAccessToken())
        assertEquals(rawRefresh, store1.getRefreshToken())

        // Verify stored preference is encrypted and never contains plaintext refresh or access tokens.
        assertEquals(1, prefs.map.size)
        val storedValue = prefs.map.values.single()
        assertFalse(storedValue.contains(rawRefresh))
        assertFalse(storedValue.contains(rawAccess))

        // Simulate app restart with a fresh TokenStore backed by same SharedPreferences & Keystore key.
        val store2 = TokenStore(prefs, crypto)
        assertNull("Access token must NOT survive process restart", store2.getAccessToken())
        assertEquals("Encrypted refresh token must round-trip across instances", rawRefresh, store2.getRefreshToken())
    }

    @Test
    fun tamperedCiphertextFailsClosedAndClearsStorage() {
        val prefs = InMemoryKeyValueStore()
        val crypto = JvmAesGcmCryptoBox()
        val store = TokenStore(prefs, crypto)

        store.saveTokens("acc-token", "rt-secret-before-tamper")
        val key = prefs.map.keys.single()
        val original = Base64.getDecoder().decode(prefs.map[key]!!)
        original[original.size - 1] = (original[original.size - 1].toInt() xor 0xFF).toByte()
        prefs.map[key] = Base64.getEncoder().encodeToString(original)

        assertNull(store.getRefreshToken())
        assertNull("Access token must also be wiped on tamper detection", store.getAccessToken())
        assertFalse("Tampered ciphertext must be removed", store.hasRefreshToken())
    }

    @Test
    fun clearWipesBothAccessAndRefreshTokens() {
        val prefs = InMemoryKeyValueStore()
        val crypto = JvmAesGcmCryptoBox()
        val store = TokenStore(prefs, crypto)

        store.saveTokens("acc-123", "rt-456")
        assertNotNull(store.getAccessToken())
        assertTrue(store.hasRefreshToken())

        store.clear()

        assertNull(store.getAccessToken())
        assertNull(store.getRefreshToken())
        assertFalse(store.hasRefreshToken())
        assertTrue(prefs.map.isEmpty())
    }
}
