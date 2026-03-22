package com.codeveil.veilvault.vault

import org.junit.Test
import javax.crypto.AEADBadTagException
import javax.crypto.spec.SecretKeySpec
import kotlin.test.assertContentEquals

class CryptoManagerTest {

    private fun fixedAesKey(): SecretKeySpec {
        val keyBytes = ByteArray(VaultCryptoSpec.KEY_LENGTH_BYTES) { index ->
            (index + 1).toByte()
        }
        return SecretKeySpec(keyBytes, "AES")
    }

    private fun validSalt(): ByteArray = ByteArray(16) { 1 }

    @Test
    fun encryptDecrypt_roundTripSucceeds() {
        val key = fixedAesKey()
        val plaintext = "hello vault".toByteArray()
        val aad = "aad".toByteArray()
        val nonce = ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 7 }

        val ciphertext = CryptoManager.encryptAesGcm(
            plaintext = plaintext,
            key = key,
            nonce = nonce,
            aad = aad
        )

        val decrypted = CryptoManager.decryptAesGcm(
            nonce = nonce,
            ciphertext = ciphertext,
            key = key,
            aad = aad
        )

        assertContentEquals(plaintext, decrypted)
    }

    @Test(expected = AEADBadTagException::class)
    fun decrypt_failsWhenCiphertextIsTampered() {
        val key = fixedAesKey()
        val plaintext = "hello vault".toByteArray()
        val aad = "aad".toByteArray()
        val nonce = ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 7 }

        val ciphertext = CryptoManager.encryptAesGcm(
            plaintext = plaintext,
            key = key,
            nonce = nonce,
            aad = aad
        ).copyOf()

        ciphertext[0] = (ciphertext[0].toInt() xor 0x01).toByte()

        CryptoManager.decryptAesGcm(
            nonce = nonce,
            ciphertext = ciphertext,
            key = key,
            aad = aad
        )
    }

    @Test(expected = AEADBadTagException::class)
    fun decrypt_failsWhenAadChanges() {
        val key = fixedAesKey()
        val plaintext = "hello vault".toByteArray()
        val nonce = ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 7 }

        val ciphertext = CryptoManager.encryptAesGcm(
            plaintext = plaintext,
            key = key,
            nonce = nonce,
            aad = "aad-1".toByteArray()
        )

        CryptoManager.decryptAesGcm(
            nonce = nonce,
            ciphertext = ciphertext,
            key = key,
            aad = "aad-2".toByteArray()
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun deriveKeyArgon2id_rejectsInvalidMemory() {
        CryptoManager.deriveKeyArgon2id(
            password = "test-password".toCharArray(),
            salt = validSalt(),
            params = CryptoManager.Argon2Params(
                memoryKiB = VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB - 1,
                timeCost = VaultCryptoSpec.ARGON2_TIME_COST,
                parallelism = VaultCryptoSpec.ARGON2_PARALLELISM
            )
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun generateSalt_rejectsTooSmallLength() {
        CryptoManager.generateSalt(VaultCryptoSpec.SALT_LENGTH_MIN_BYTES - 1)
    }
}
