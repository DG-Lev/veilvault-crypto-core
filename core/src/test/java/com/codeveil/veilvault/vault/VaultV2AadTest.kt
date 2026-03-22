package com.codeveil.veilvault.vault

import org.junit.Assert.assertEquals
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64
import kotlin.test.assertContentEquals

class VaultV2AadTest {

    private fun validSaltB64(): String {
        return Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
    }

    private fun validNonceB64(): String {
        return Base64.getEncoder()
            .encodeToString(ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 2 })
    }

    @Test
    fun buildCanonicalAadString_matchesPinnedFormatVector() {
        val aad = VaultV2Aad.buildCanonicalAadString(
            magic = VaultCryptoSpec.VAULT_MAGIC,
            version = VaultCryptoSpec.VAULT_VERSION,
            kdfName = VaultCryptoSpec.KDF_NAME,
            kdfV = VaultCryptoSpec.ARGON2_VERSION,
            mKiB = VaultCryptoSpec.ARGON2_MEMORY_KIB,
            t = VaultCryptoSpec.ARGON2_TIME_COST,
            p = VaultCryptoSpec.ARGON2_PARALLELISM,
            saltB64 = validSaltB64(),
            encName = VaultCryptoSpec.ENC_NAME,
            nonceB64 = validNonceB64()
        )

        assertEquals(
            "VEILVAULT|2|argon2id|19|65536|3|1|AQEBAQEBAQEBAQEBAQEBAQ==|aes-256-gcm|AgICAgICAgICAgIC",
            aad
        )
    }

    @Test
    fun buildAadBytes_matchesPinnedUtf8Bytes() {
        val file = VaultFileV2(
            magic = VaultCryptoSpec.VAULT_MAGIC,
            version = VaultCryptoSpec.VAULT_VERSION,
            kdf = VaultFileV2.KdfBlock(
                name = VaultCryptoSpec.KDF_NAME,
                v = VaultCryptoSpec.ARGON2_VERSION,
                m_kib = VaultCryptoSpec.ARGON2_MEMORY_KIB,
                t = VaultCryptoSpec.ARGON2_TIME_COST,
                p = VaultCryptoSpec.ARGON2_PARALLELISM,
                salt_b64 = validSaltB64()
            ),
            enc = VaultFileV2.EncBlock(
                name = VaultCryptoSpec.ENC_NAME,
                nonce_b64 = validNonceB64()
            ),
            ct_b64 = Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
        )

        val aadBytes = VaultV2Aad.buildAadBytes(file)

        assertContentEquals(
            "VEILVAULT|2|argon2id|19|65536|3|1|AQEBAQEBAQEBAQEBAQEBAQ==|aes-256-gcm|AgICAgICAgICAgIC"
                .toByteArray(StandardCharsets.UTF_8),
            aadBytes
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildCanonicalAadString_rejectsInvalidMagic() {
        VaultV2Aad.buildCanonicalAadString(
            magic = "BADMAGIC",
            version = VaultCryptoSpec.VAULT_VERSION,
            kdfName = VaultCryptoSpec.KDF_NAME,
            kdfV = VaultCryptoSpec.ARGON2_VERSION,
            mKiB = VaultCryptoSpec.ARGON2_MEMORY_KIB,
            t = VaultCryptoSpec.ARGON2_TIME_COST,
            p = VaultCryptoSpec.ARGON2_PARALLELISM,
            saltB64 = validSaltB64(),
            encName = VaultCryptoSpec.ENC_NAME,
            nonceB64 = validNonceB64()
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildCanonicalAadString_rejectsInvalidNonceLength() {
        val shortNonceB64 = Base64.getEncoder().encodeToString(ByteArray(8) { 3 })

        VaultV2Aad.buildCanonicalAadString(
            magic = VaultCryptoSpec.VAULT_MAGIC,
            version = VaultCryptoSpec.VAULT_VERSION,
            kdfName = VaultCryptoSpec.KDF_NAME,
            kdfV = VaultCryptoSpec.ARGON2_VERSION,
            mKiB = VaultCryptoSpec.ARGON2_MEMORY_KIB,
            t = VaultCryptoSpec.ARGON2_TIME_COST,
            p = VaultCryptoSpec.ARGON2_PARALLELISM,
            saltB64 = validSaltB64(),
            encName = VaultCryptoSpec.ENC_NAME,
            nonceB64 = shortNonceB64
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun buildCanonicalAadString_rejectsDelimiterInMagic() {
        VaultV2Aad.buildCanonicalAadString(
            magic = "VEIL|VAULT",
            version = VaultCryptoSpec.VAULT_VERSION,
            kdfName = VaultCryptoSpec.KDF_NAME,
            kdfV = VaultCryptoSpec.ARGON2_VERSION,
            mKiB = VaultCryptoSpec.ARGON2_MEMORY_KIB,
            t = VaultCryptoSpec.ARGON2_TIME_COST,
            p = VaultCryptoSpec.ARGON2_PARALLELISM,
            saltB64 = validSaltB64(),
            encName = VaultCryptoSpec.ENC_NAME,
            nonceB64 = validNonceB64()
        )
    }
}
