package com.codeveil.veilvault.vault

import org.json.JSONObject
import java.util.Base64

/**
 * Mirrors the authenticated vault envelope stored on disk.
 *
 * Header fields are bound into deterministic AAD. Ciphertext authenticity is
 * then enforced by GCM at decrypt time.
 */
@Suppress("PropertyName")
data class VaultFileV2(
    val magic: String,
    val version: Int,
    val kdf: KdfBlock,
    val enc: EncBlock,
    val ct_b64: String
) {
    @Suppress("PropertyName")
    data class KdfBlock(
        val name: String,
        val v: Int,
        val m_kib: Int,
        val t: Int,
        val p: Int,
        val salt_b64: String
    )

    @Suppress("PropertyName")
    data class EncBlock(
        val name: String,
        val nonce_b64: String
    )

    /**
     * Read validation accepts only header profiles this implementation can
     * derive, authenticate, and decrypt.
     */
    fun validateHeaderForReadOrThrow() {
        require(magic == VaultCryptoSpec.VAULT_MAGIC) { "Invalid magic" }
        require(version == VaultCryptoSpec.VAULT_VERSION) { "Invalid version" }

        require(kdf.name == VaultCryptoSpec.KDF_NAME) { "Unsupported KDF" }
        require(kdf.v == VaultCryptoSpec.ARGON2_VERSION) { "Unsupported Argon2 version" }
        require(kdf.m_kib in VaultCryptoSpec.ARGON2_MEMORY_MIN_KIB..VaultCryptoSpec.ARGON2_MEMORY_MAX_KIB) {
            "Argon2 memory out of range"
        }
        require(kdf.t in VaultCryptoSpec.ARGON2_TIME_MIN..VaultCryptoSpec.ARGON2_TIME_MAX) {
            "Argon2 time cost out of range"
        }
        require(kdf.p == VaultCryptoSpec.ARGON2_PARALLELISM) {
            "Unsupported Argon2 parallelism"
        }

        val salt = decodeCanonicalB64OrThrow(kdf.salt_b64, "salt_b64")
        require(salt.size in VaultCryptoSpec.SALT_LENGTH_MIN_BYTES..VaultCryptoSpec.SALT_LENGTH_MAX_BYTES) {
            "Invalid salt length"
        }

        require(enc.name == VaultCryptoSpec.ENC_NAME) { "Unsupported encryption" }
        val nonce = decodeCanonicalB64OrThrow(enc.nonce_b64, "nonce_b64")
        require(nonce.size == VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { "Invalid nonce length" }
    }

    /**
     * Structural checks here run before derivation, AAD construction, and decrypt.
     */
    fun validateForReadOrThrow() {
        validateHeaderForReadOrThrow()

        require(ct_b64.isNotBlank()) { "Missing ciphertext" }
        val ciphertext = decodeCanonicalB64OrThrow(ct_b64, "ct_b64")
        require(ciphertext.size <= VaultCryptoSpec.MAX_VAULT_CIPHERTEXT_BYTES) {
            "Ciphertext exceeds supported size"
        }
    }

    /**
     * Write validation is intentionally narrower than read validation and accepts
     * only the exact profile emitted for new files.
     */
    fun validateHeaderForWriteOrThrow() {
        require(magic == VaultCryptoSpec.VAULT_MAGIC) { "Invalid magic" }
        require(version == VaultCryptoSpec.VAULT_VERSION) { "Invalid version" }

        require(kdf.name == VaultCryptoSpec.KDF_NAME) { "Unsupported KDF" }
        require(kdf.v == VaultCryptoSpec.ARGON2_VERSION) { "Unsupported Argon2 version" }
        require(kdf.m_kib == VaultCryptoSpec.ARGON2_MEMORY_KIB) { "Invalid Argon2 memory" }
        require(kdf.t == VaultCryptoSpec.ARGON2_TIME_COST) { "Invalid Argon2 time cost" }
        require(kdf.p == VaultCryptoSpec.ARGON2_PARALLELISM) { "Unsupported Argon2 parallelism" }

        val salt = decodeCanonicalB64OrThrow(kdf.salt_b64, "salt_b64")
        require(salt.size in VaultCryptoSpec.SALT_LENGTH_MIN_BYTES..VaultCryptoSpec.SALT_LENGTH_MAX_BYTES) {
            "Invalid salt length"
        }

        require(enc.name == VaultCryptoSpec.ENC_NAME) { "Unsupported encryption" }
        val nonce = decodeCanonicalB64OrThrow(enc.nonce_b64, "nonce_b64")
        require(nonce.size == VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { "Invalid nonce length" }
    }

    fun validateForWriteOrThrow() {
        validateHeaderForWriteOrThrow()

        require(ct_b64.isNotBlank()) { "Missing ciphertext" }
        val ciphertext = decodeCanonicalB64OrThrow(ct_b64, "ct_b64")
        require(ciphertext.size <= VaultCryptoSpec.MAX_VAULT_CIPHERTEXT_BYTES) {
            "Ciphertext exceeds supported size"
        }
    }

    fun decodedSalt(): ByteArray = decodeCanonicalB64OrThrow(kdf.salt_b64, "salt_b64")

    fun decodedNonce(): ByteArray = decodeCanonicalB64OrThrow(enc.nonce_b64, "nonce_b64")

    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("magic", magic)
            put("version", version)

            put("kdf", JSONObject().apply {
                put("name", kdf.name)
                put("v", kdf.v)
                put("m_kib", kdf.m_kib)
                put("t", kdf.t)
                put("p", kdf.p)
                put("salt_b64", kdf.salt_b64)
            })

            put("enc", JSONObject().apply {
                put("name", enc.name)
                put("nonce_b64", enc.nonce_b64)
            })

            put("ct_b64", ct_b64)
        }
    }

    companion object {
        fun fromJson(obj: JSONObject): VaultFileV2 {
            val magic = obj.optString("magic", "")
            val version = obj.optInt("version", -1)

            val kdfObj = obj.optJSONObject("kdf") ?: JSONObject()
            val encObj = obj.optJSONObject("enc") ?: JSONObject()

            val kdf = KdfBlock(
                name = kdfObj.optString("name", ""),
                v = kdfObj.optInt("v", -1),
                m_kib = kdfObj.optInt("m_kib", -1),
                t = kdfObj.optInt("t", -1),
                p = kdfObj.optInt("p", -1),
                salt_b64 = kdfObj.optString("salt_b64", "")
            )

            val enc = EncBlock(
                name = encObj.optString("name", ""),
                nonce_b64 = encObj.optString("nonce_b64", "")
            )

            val ct = obj.optString("ct_b64", "")

            return VaultFileV2(
                magic = magic,
                version = version,
                kdf = kdf,
                enc = enc,
                ct_b64 = ct
            )
        }

        internal fun decodeCanonicalB64OrThrow(b64: String, fieldName: String): ByteArray {
            require(b64.isNotBlank()) { "Missing $fieldName" }

            val decoded = try {
                Base64.getDecoder().decode(b64)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Invalid base64 for $fieldName", e)
            }

            val canonical = Base64.getEncoder().encodeToString(decoded)
            require(canonical == b64) { "Non-canonical base64 for $fieldName" }

            return decoded
        }
    }
}
