package com.codeveil.veilvault.vault

import org.junit.Test
import java.util.Base64

class VaultFileV2Test {

    private fun validSaltB64(): String {
        return Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
    }

    private fun validNonceB64(): String {
        return Base64.getEncoder()
            .encodeToString(ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 2 })
    }

    private fun validCiphertextB64(): String {
        return Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
    }

    private fun validModel(
        memoryKiB: Int = VaultCryptoSpec.ARGON2_MEMORY_KIB,
        timeCost: Int = VaultCryptoSpec.ARGON2_TIME_COST
    ): VaultFileV2 {
        return VaultFileV2(
            magic = VaultCryptoSpec.VAULT_MAGIC,
            version = VaultCryptoSpec.VAULT_VERSION,
            kdf = VaultFileV2.KdfBlock(
                name = VaultCryptoSpec.KDF_NAME,
                v = VaultCryptoSpec.ARGON2_VERSION,
                m_kib = memoryKiB,
                t = timeCost,
                p = VaultCryptoSpec.ARGON2_PARALLELISM,
                salt_b64 = validSaltB64()
            ),
            enc = VaultFileV2.EncBlock(
                name = VaultCryptoSpec.ENC_NAME,
                nonce_b64 = validNonceB64()
            ),
            ct_b64 = validCiphertextB64()
        )
    }

    @Test
    fun validateForRead_acceptsValidModel() {
        validModel().validateForReadOrThrow()
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateForRead_rejectsNonCanonicalSaltBase64() {
        val model = validModel().copy(
            kdf = validModel().kdf.copy(
                salt_b64 = "AQ=="
            )
        )

        model.validateForReadOrThrow()
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateForRead_rejectsInvalidNonceLength() {
        val badNonce = Base64.getEncoder().encodeToString(ByteArray(8) { 9 })

        val model = validModel().copy(
            enc = validModel().enc.copy(nonce_b64 = badNonce)
        )

        model.validateForReadOrThrow()
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateForRead_rejectsOversizedCiphertext() {
        val oversized = ByteArray(VaultCryptoSpec.MAX_VAULT_CIPHERTEXT_BYTES + 1) { 7 }
        val model = validModel().copy(
            ct_b64 = Base64.getEncoder().encodeToString(oversized)
        )

        model.validateForReadOrThrow()
    }

    @Test(expected = IllegalArgumentException::class)
    fun validateHeaderForWrite_rejectsNonDefaultMemoryProfile() {
        validModel(memoryKiB = VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB)
            .validateHeaderForWriteOrThrow()
    }
}
