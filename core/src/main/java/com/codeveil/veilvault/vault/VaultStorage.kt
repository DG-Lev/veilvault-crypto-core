package com.codeveil.veilvault.vault

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.SecretKey

object VaultStorage {

    private const val VAULT_FILE_NAME = "vault.dat"

    private val DEFAULT_KDF_PARAMS = CryptoManager.Argon2Params(
        memoryKiB = VaultCryptoSpec.ARGON2_MEMORY_KIB,
        timeCost = VaultCryptoSpec.ARGON2_TIME_COST,
        parallelism = VaultCryptoSpec.ARGON2_PARALLELISM
    )

    sealed class CreateResult {
        object Success : CreateResult()
        data class Error(val message: String) : CreateResult()
    }

    sealed class UnlockResult {
        data class Success(
            val vaultJson: JSONObject,
            val kdfParams: CryptoManager.Argon2Params,
            val salt: ByteArray,
            val key: SecretKey
        ) : UnlockResult()

        object FileNotFound : UnlockResult()

        /**
         * Wrong password, tampering, and envelope/ciphertext corruption collapse to
         * the same result at this layer.
         */
        object AuthenticationFailed : UnlockResult()

        data class Error(val message: String) : UnlockResult()
    }

    sealed class VerifyPasswordResult {
        object Success : VerifyPasswordResult()
        object FileNotFound : VerifyPasswordResult()

        /**
         * Wrong password, tampering, and envelope/ciphertext corruption collapse to
         * the same result at this layer.
         */
        object AuthenticationFailed : VerifyPasswordResult()

        data class Error(val message: String) : VerifyPasswordResult()
    }

    sealed class SaveResult {
        object Success : SaveResult()
        data class Error(val message: String) : SaveResult()
    }

    private class VaultReadInputs(
        val kdfParams: CryptoManager.Argon2Params,
        val salt: ByteArray,
        val nonce: ByteArray,
        val ciphertext: ByteArray,
        val aad: ByteArray
    )

    fun vaultExists(context: Context): Boolean = getVaultFile(context).exists()

    fun createEmptyVault(context: Context, password: CharArray): CreateResult {
        return try {
            val salt = CryptoManager.generateSalt()
            val kdfParams = DEFAULT_KDF_PARAMS
            val key = CryptoManager.deriveKeyArgon2id(password, salt, kdfParams)

            val vaultJson = VaultPayload.createEmpty()
            val plaintextBytes = vaultJson.toString().toByteArray(StandardCharsets.UTF_8)

            val nonce = CryptoManager.generateNonce()
            val header = buildHeader(
                kdfParams = kdfParams,
                salt = salt,
                nonce = nonce
            )

            val aad = VaultV2Aad.buildAadBytes(header)
            val ciphertext = CryptoManager.encryptAesGcm(
                plaintext = plaintextBytes,
                key = key,
                nonce = nonce,
                aad = aad
            )

            val fileModel = header.copy(
                ct_b64 = Base64.getEncoder().encodeToString(ciphertext)
            )

            val writeOk = writeOuterAtomic(context, fileModel.toJson())
            if (!writeOk) {
                return CreateResult.Error("Failed to write vault file.")
            }

            CreateResult.Success
        } catch (_: Exception) {
            CreateResult.Error("Failed to create vault.")
        }
    }

    fun unlockVault(context: Context, password: CharArray): UnlockResult {
        val file = getVaultFile(context)
        if (!file.exists()) return UnlockResult.FileNotFound

        return try {
            val read = parseVaultForRead(file)
            val key = CryptoManager.deriveKeyArgon2id(password, read.salt, read.kdfParams)

            val plaintextBytes = try {
                CryptoManager.decryptAesGcm(
                    nonce = read.nonce,
                    ciphertext = read.ciphertext,
                    key = key,
                    aad = read.aad
                )
            } catch (_: AEADBadTagException) {
                return UnlockResult.AuthenticationFailed
            }

            val vaultJson = VaultPayload.parseAndNormalize(plaintextBytes)

            UnlockResult.Success(
                vaultJson = vaultJson,
                kdfParams = read.kdfParams,
                salt = read.salt,
                key = key
            )
        } catch (_: AEADBadTagException) {
            UnlockResult.AuthenticationFailed
        } catch (_: IllegalArgumentException) {
            UnlockResult.Error("Vault file is invalid.")
        } catch (_: Exception) {
            UnlockResult.Error("Failed to unlock vault.")
        }
    }

    fun verifyMasterPassword(context: Context, password: CharArray): VerifyPasswordResult {
        val file = getVaultFile(context)
        if (!file.exists()) return VerifyPasswordResult.FileNotFound

        return try {
            val read = parseVaultForRead(file)
            val key = CryptoManager.deriveKeyArgon2id(password, read.salt, read.kdfParams)

            val plaintextBytes = try {
                CryptoManager.decryptAesGcm(
                    nonce = read.nonce,
                    ciphertext = read.ciphertext,
                    key = key,
                    aad = read.aad
                )
            } catch (_: AEADBadTagException) {
                return VerifyPasswordResult.AuthenticationFailed
            }

            try {
                VerifyPasswordResult.Success
            } finally {
                plaintextBytes.fill(0)
            }
        } catch (_: AEADBadTagException) {
            VerifyPasswordResult.AuthenticationFailed
        } catch (_: IllegalArgumentException) {
            VerifyPasswordResult.Error("Vault file is invalid.")
        } catch (_: Exception) {
            VerifyPasswordResult.Error("Failed to verify vault password.")
        }
    }

    fun saveVault(
        context: Context,
        vaultJson: JSONObject,
        kdfParams: CryptoManager.Argon2Params,
        salt: ByteArray,
        key: SecretKey
    ): SaveResult {
        return try {
            val plaintext = vaultJson.toString().toByteArray(StandardCharsets.UTF_8)

            val nonce = CryptoManager.generateNonce()
            val header = buildHeader(
                kdfParams = kdfParams,
                salt = salt,
                nonce = nonce
            )

            val aad = VaultV2Aad.buildAadBytes(header)
            val ciphertext = CryptoManager.encryptAesGcm(
                plaintext = plaintext,
                key = key,
                nonce = nonce,
                aad = aad
            )

            val fileModel = header.copy(
                ct_b64 = Base64.getEncoder().encodeToString(ciphertext)
            )

            val ok = writeOuterAtomic(context, fileModel.toJson())
            if (!ok) return SaveResult.Error("Failed to save vault.")

            SaveResult.Success
        } catch (_: IllegalArgumentException) {
            SaveResult.Error("Vault data is invalid.")
        } catch (_: Exception) {
            SaveResult.Error("Failed to save vault.")
        }
    }

    fun deleteVault(context: Context): Boolean {
        val file = getVaultFile(context)
        if (!file.exists()) return true
        return try {
            file.delete()
        } catch (_: SecurityException) {
            false
        }
    }

    private fun getVaultFile(context: Context): File = File(context.filesDir, VAULT_FILE_NAME)

    private fun parseVaultForRead(file: File): VaultReadInputs {
        require(file.length() in 1..VaultCryptoSpec.MAX_VAULT_FILE_BYTES.toLong()) {
            "Vault file exceeds supported size"
        }

        val outer = JSONObject(file.readText(StandardCharsets.UTF_8))
        val parsed = VaultFileV2.fromJson(outer)

        parsed.validateForReadOrThrow()

        val kdfParams = CryptoManager.Argon2Params(
            memoryKiB = parsed.kdf.m_kib,
            timeCost = parsed.kdf.t,
            parallelism = parsed.kdf.p
        )

        val salt = parsed.decodedSalt()
        val nonce = parsed.decodedNonce()
        val ciphertext = VaultFileV2.decodeCanonicalB64OrThrow(parsed.ct_b64, "ct_b64")
        require(ciphertext.size <= VaultCryptoSpec.MAX_VAULT_CIPHERTEXT_BYTES) {
            "Ciphertext exceeds supported size"
        }

        val aad = VaultV2Aad.buildAadBytes(parsed)

        return VaultReadInputs(
            kdfParams = kdfParams,
            salt = salt,
            nonce = nonce,
            ciphertext = ciphertext,
            aad = aad
        )
    }

    private fun buildHeader(
        kdfParams: CryptoManager.Argon2Params,
        salt: ByteArray,
        nonce: ByteArray
    ): VaultFileV2 {
        return VaultFileV2(
            magic = VaultCryptoSpec.VAULT_MAGIC,
            version = VaultCryptoSpec.VAULT_VERSION,
            kdf = VaultFileV2.KdfBlock(
                name = VaultCryptoSpec.KDF_NAME,
                v = VaultCryptoSpec.ARGON2_VERSION,
                m_kib = kdfParams.memoryKiB,
                t = kdfParams.timeCost,
                p = kdfParams.parallelism,
                salt_b64 = Base64.getEncoder().encodeToString(salt)
            ),
            enc = VaultFileV2.EncBlock(
                name = VaultCryptoSpec.ENC_NAME,
                nonce_b64 = Base64.getEncoder().encodeToString(nonce)
            ),
            ct_b64 = ""
        )
    }

    private fun writeOuterAtomic(context: Context, outer: JSONObject): Boolean {
        val vaultFile = getVaultFile(context)
        val tmpFile = File(context.filesDir, "$VAULT_FILE_NAME.tmp")
        val bakFile = File(context.filesDir, "$VAULT_FILE_NAME.bak")

        return try {
            tmpFile.writeText(outer.toString(), StandardCharsets.UTF_8)

            try {
                Files.move(
                    tmpFile.toPath(),
                    vaultFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE
                )
                true
            } catch (_: Exception) {
                try {
                    Files.move(
                        tmpFile.toPath(),
                        vaultFile.toPath(),
                        StandardCopyOption.REPLACE_EXISTING
                    )
                    true
                } catch (_: Exception) {
                    try {
                        /**
                         * Last-resort promotion path when direct moves are unavailable.
                         * Best effort only; failure restores the previous vault when possible.
                         */
                        if (bakFile.exists()) {
                            try {
                                bakFile.delete()
                            } catch (_: SecurityException) {
                            }
                        }

                        if (vaultFile.exists()) {
                            val movedToBak = vaultFile.renameTo(bakFile)
                            if (!movedToBak) return false
                        }

                        val promoted = tmpFile.renameTo(vaultFile)
                        if (promoted) {
                            try {
                                if (bakFile.exists()) bakFile.delete()
                            } catch (_: SecurityException) {
                            }
                            true
                        } else {
                            try {
                                if (vaultFile.exists()) vaultFile.delete()
                            } catch (_: SecurityException) {
                            }
                            if (bakFile.exists()) {
                                bakFile.renameTo(vaultFile)
                            }
                            false
                        }
                    } catch (_: Exception) {
                        false
                    }
                }
            }
        } catch (_: Exception) {
            false
        } finally {
            try {
                if (tmpFile.exists()) tmpFile.delete()
            } catch (_: SecurityException) {
            }
        }
    }
}
