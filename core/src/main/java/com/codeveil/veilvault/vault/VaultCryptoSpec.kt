package com.codeveil.veilvault.vault

/**
 * Central cryptographic and container constants for the local vault format.
 *
 * These values are part of the on-disk contract for this implementation.
 * Changes here require explicit migration handling.
 */
object VaultCryptoSpec {

    const val VAULT_MAGIC = "VEILVAULT"
    const val VAULT_VERSION = 2

    /**
     * Sized for structured vault records, not document or attachment storage.
     */
    const val MAX_VAULT_FILE_BYTES = 4 * 1024 * 1024
    const val MAX_VAULT_CIPHERTEXT_BYTES = 3 * 1024 * 1024

    const val KDF_NAME = "argon2id"

    /**
     * Argon2 version 19 (0x13).
     */
    const val ARGON2_VERSION = 19

    const val KEY_LENGTH_BYTES = 32

    const val ARGON2_MEMORY_KIB = 65_536
    const val ARGON2_TIME_COST = 3

    /**
     * Parallelism is fixed for this implementation.
     */
    const val ARGON2_PARALLELISM = 1

    /**
     * These bounds are both the parse contract and the runtime contract.
     */
    const val ARGON2_MEMORY_MIN_KIB = 8 * 1024
    const val ARGON2_MEMORY_MAX_KIB = 128 * 1024
    const val ARGON2_TIME_MIN = 1
    const val ARGON2_TIME_MAX = 4
    const val ARGON2_PARALLELISM_MIN = 1
    const val ARGON2_PARALLELISM_MAX = 1

    const val ENC_NAME = "aes-256-gcm"

    /**
     * 96-bit nonce for GCM.
     */
    const val GCM_NONCE_LENGTH_BYTES = 12

    const val GCM_TAG_LENGTH_BITS = 128

    const val SALT_LENGTH_MIN_BYTES = 16
    const val SALT_LENGTH_MAX_BYTES = 32
    const val DEFAULT_SALT_LENGTH_BYTES = 16
}
