package com.codeveil.veilvault.vault

import java.nio.charset.StandardCharsets

/**
 * Deterministic AAD builder for vault v2.
 *
 * Field order and representation are part of the on-disk contract and must
 * remain stable for this format version.
 */
object VaultV2Aad {

    private const val SEP = "|"

    fun buildAadBytes(file: VaultFileV2): ByteArray {
        file.validateHeaderForReadOrThrow()

        val aad = buildCanonicalAadString(
            magic = file.magic,
            version = file.version,
            kdfName = file.kdf.name,
            kdfV = file.kdf.v,
            mKiB = file.kdf.m_kib,
            t = file.kdf.t,
            p = file.kdf.p,
            saltB64 = file.kdf.salt_b64,
            encName = file.enc.name,
            nonceB64 = file.enc.nonce_b64
        )

        return aad.toByteArray(StandardCharsets.UTF_8)
    }

    fun buildCanonicalAadString(
        magic: String,
        version: Int,
        kdfName: String,
        kdfV: Int,
        mKiB: Int,
        t: Int,
        p: Int,
        saltB64: String,
        encName: String,
        nonceB64: String
    ): String {
        require(magic == VaultCryptoSpec.VAULT_MAGIC) { "Invalid magic" }
        require(version == VaultCryptoSpec.VAULT_VERSION) { "Invalid version" }

        require(kdfName == VaultCryptoSpec.KDF_NAME) { "Invalid KDF name" }
        require(kdfV == VaultCryptoSpec.ARGON2_VERSION) { "Invalid Argon2 version" }
        require(mKiB in VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB..VaultCryptoSpec.ARGON2_MEMORY_MAX_KIB) {
            "Argon2 memory out of range"
        }
        require(t in VaultCryptoSpec.ARGON2_TIME_MIN..VaultCryptoSpec.ARGON2_TIME_MAX) {
            "Argon2 time cost out of range"
        }
        require(p == VaultCryptoSpec.ARGON2_PARALLELISM) {
            "Unsupported Argon2 parallelism"
        }

        require(encName == VaultCryptoSpec.ENC_NAME) { "Invalid encryption name" }

        val salt = VaultFileV2.decodeCanonicalB64OrThrow(saltB64, "salt_b64")
        require(salt.size in VaultCryptoSpec.SALT_LENGTH_MIN_BYTES..VaultCryptoSpec.SALT_LENGTH_MAX_BYTES) {
            "Invalid salt length"
        }

        val nonce = VaultFileV2.decodeCanonicalB64OrThrow(nonceB64, "nonce_b64")
        require(nonce.size == VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { "Invalid nonce length" }

        require(!magic.contains(SEP)) { "magic contains delimiter" }
        require(!kdfName.contains(SEP)) { "kdfName contains delimiter" }
        require(!saltB64.contains(SEP)) { "saltB64 contains delimiter" }
        require(!encName.contains(SEP)) { "encName contains delimiter" }
        require(!nonceB64.contains(SEP)) { "nonceB64 contains delimiter" }

        return buildString(128) {
            append(magic)
            append(SEP)
            append(version)

            append(SEP)
            append(kdfName)
            append(SEP)
            append(kdfV)
            append(SEP)
            append(mKiB)
            append(SEP)
            append(t)
            append(SEP)
            append(p)
            append(SEP)
            append(saltB64)

            append(SEP)
            append(encName)
            append(SEP)
            append(nonceB64)
        }
    }
}
