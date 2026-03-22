package com.codeveil.veilvault.vault

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoManager {

    private const val AES_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val AES_ALGORITHM = "AES"

    private val secureRandom = SecureRandom()

    data class Argon2Params(
        val memoryKiB: Int = VaultCryptoSpec.ARGON2_MEMORY_KIB,
        val timeCost: Int = VaultCryptoSpec.ARGON2_TIME_COST,
        val parallelism: Int = VaultCryptoSpec.ARGON2_PARALLELISM
    )

    data class EncryptionResult(
        val nonce: ByteArray,
        val ciphertext: ByteArray
    )

    fun generateSalt(lengthBytes: Int = VaultCryptoSpec.DEFAULT_SALT_LENGTH_BYTES): ByteArray {
        require(lengthBytes in VaultCryptoSpec.SALT_LENGTH_MIN_BYTES..VaultCryptoSpec.SALT_LENGTH_MAX_BYTES) {
            "Salt length must be ${VaultCryptoSpec.SALT_LENGTH_MIN_BYTES}..${VaultCryptoSpec.SALT_LENGTH_MAX_BYTES} bytes"
        }
        return ByteArray(lengthBytes).also { secureRandom.nextBytes(it) }
    }

    fun generateNonce(): ByteArray {
        return ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
    }

    /**
     * Returns the raw Argon2id output. Callers that retain or compare it own its lifetime.
     */
    fun derivePasswordVerifierBytesArgon2id(
        password: CharArray,
        salt: ByteArray,
        params: Argon2Params
    ): ByteArray {
        return deriveArgon2idBytes(
            password = password,
            salt = salt,
            params = params,
            outLen = VaultCryptoSpec.KEY_LENGTH_BYTES
        )
    }

    /**
     * Parameters are persisted with the vault header, but only values within the
     * supported local profile are accepted.
     */
    fun deriveKeyArgon2id(
        password: CharArray,
        salt: ByteArray,
        params: Argon2Params
    ): SecretKey {
        val keyBytes = deriveArgon2idBytes(
            password = password,
            salt = salt,
            params = params,
            outLen = VaultCryptoSpec.KEY_LENGTH_BYTES
        )

        try {
            return SecretKeySpec(keyBytes, AES_ALGORITHM)
        } finally {
            wipe(keyBytes)
        }
    }

    private fun deriveArgon2idBytes(
        password: CharArray,
        salt: ByteArray,
        params: Argon2Params,
        outLen: Int
    ): ByteArray {
        require(salt.size in VaultCryptoSpec.SALT_LENGTH_MIN_BYTES..VaultCryptoSpec.SALT_LENGTH_MAX_BYTES) {
            "Salt must be ${VaultCryptoSpec.SALT_LENGTH_MIN_BYTES}..${VaultCryptoSpec.SALT_LENGTH_MAX_BYTES} bytes"
        }
        require(
            params.memoryKiB in VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB..VaultCryptoSpec.ARGON2_MEMORY_MAX_KIB
        ) {
            "memoryKiB must be ${VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB}..${VaultCryptoSpec.ARGON2_MEMORY_MAX_KIB}"
        }
        require(
            params.timeCost in VaultCryptoSpec.ARGON2_TIME_MIN..VaultCryptoSpec.ARGON2_TIME_MAX
        ) {
            "timeCost must be ${VaultCryptoSpec.ARGON2_TIME_MIN}..${VaultCryptoSpec.ARGON2_TIME_MAX}"
        }
        require(
            params.parallelism in VaultCryptoSpec.ARGON2_PARALLELISM_MIN..VaultCryptoSpec.ARGON2_PARALLELISM_MAX
        ) {
            "parallelism must be ${VaultCryptoSpec.ARGON2_PARALLELISM}"
        }
        require(outLen > 0) { "Invalid outLen" }

        val passwordBytes = encodeUtf8(password)

        try {
            val derivedBytes = Argon2Native.deriveKeyArgon2id(
                passwordBytes = passwordBytes,
                salt = salt,
                mKiB = params.memoryKiB,
                t = params.timeCost,
                p = params.parallelism,
                outLen = outLen,
                version = VaultCryptoSpec.ARGON2_VERSION
            )

            if (derivedBytes.size != outLen) {
                wipe(derivedBytes)
                throw IllegalStateException("Argon2id derivation failed")
            }

            return derivedBytes
        } finally {
            wipe(passwordBytes)
        }
    }

    fun encryptAesGcm(
        plaintext: ByteArray,
        key: SecretKey,
        aad: ByteArray? = null
    ): EncryptionResult {
        val nonce = generateNonce()
        val ciphertext = encryptAesGcm(
            plaintext = plaintext,
            key = key,
            nonce = nonce,
            aad = aad
        )
        return EncryptionResult(nonce = nonce, ciphertext = ciphertext)
    }

    /**
     * Vault v2 commits the nonce into authenticated header data, so it must be fixed
     * before encryption starts.
     */
    fun encryptAesGcm(
        plaintext: ByteArray,
        key: SecretKey,
        nonce: ByteArray,
        aad: ByteArray? = null
    ): ByteArray {
        require(nonce.size == VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { "Invalid nonce length" }

        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        val spec = GCMParameterSpec(VaultCryptoSpec.GCM_TAG_LENGTH_BITS, nonce)
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)

        if (aad != null) {
            cipher.updateAAD(aad)
        }

        return cipher.doFinal(plaintext)
    }

    /**
     * Any mismatch in key, nonce, ciphertext, or AAD must fail authentication.
     */
    fun decryptAesGcm(
        nonce: ByteArray,
        ciphertext: ByteArray,
        key: SecretKey,
        aad: ByteArray? = null
    ): ByteArray {
        require(nonce.size == VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { "Invalid nonce length" }

        val cipher = Cipher.getInstance(AES_TRANSFORMATION)
        val spec = GCMParameterSpec(VaultCryptoSpec.GCM_TAG_LENGTH_BITS, nonce)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)

        if (aad != null) {
            cipher.updateAAD(aad)
        }

        return cipher.doFinal(ciphertext)
    }

    /**
     * Avoids intermediate String creation for password material.
     */
    private fun encodeUtf8(chars: CharArray): ByteArray {
        val encoder = StandardCharsets.UTF_8
            .newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)

        val charBuf = CharBuffer.wrap(chars)
        val out = ByteArray((chars.size * 4).coerceAtLeast(1))
        val byteBuf = ByteBuffer.wrap(out)

        val result = encoder.encode(charBuf, byteBuf, true)
        if (result.isError) {
            wipe(out)
            result.throwException()
        }

        val flush = encoder.flush(byteBuf)
        if (flush.isError) {
            wipe(out)
            flush.throwException()
        }

        val used = byteBuf.position()
        return out.copyOf(used).also { wipe(out) }
    }

    private fun wipe(bytes: ByteArray) {
        for (i in bytes.indices) {
            bytes[i] = 0
        }
    }
}

