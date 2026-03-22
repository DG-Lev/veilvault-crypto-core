package com.codeveil.veilvault.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.nio.charset.StandardCharsets
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class VaultStorageInstrumentedTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun password(): CharArray = "correct horse battery staple".toCharArray()

    @Before
    @After
    fun cleanVaultFile() {
        VaultStorage.deleteVault(context)
        context.getFileStreamPath("vault.dat.bak").delete()
        context.getFileStreamPath("vault.dat.tmp").delete()
    }

    @Test
    fun createEmptyVault_thenUnlockWithCorrectPassword_succeeds() {
        assertEquals(
            VaultStorage.CreateResult.Success,
            VaultStorage.createEmptyVault(context, password())
        )

        val unlock = VaultStorage.unlockVault(context, password())
        assertTrue(unlock is VaultStorage.UnlockResult.Success)

        unlock as VaultStorage.UnlockResult.Success
        assertTrue(VaultStorage.vaultExists(context))
        assertEquals(0, unlock.vaultJson.getJSONArray("items").length())
    }

    @Test
    fun unlockWithWrongPassword_returnsAuthenticationFailed() {
        assertEquals(
            VaultStorage.CreateResult.Success,
            VaultStorage.createEmptyVault(context, password())
        )

        val result = VaultStorage.unlockVault(context, "wrong password".toCharArray())

        assertEquals(VaultStorage.UnlockResult.AuthenticationFailed, result)
    }

    @Test
    fun saveModifiedVault_thenReopen_persistsPayload() {
        assertEquals(
            VaultStorage.CreateResult.Success,
            VaultStorage.createEmptyVault(context, password())
        )

        val unlock = VaultStorage.unlockVault(context, password())
        assertTrue(unlock is VaultStorage.UnlockResult.Success)
        unlock as VaultStorage.UnlockResult.Success

        val updatedVault = JSONObject().apply {
            put(
                "items",
                JSONArray().put(
                    JSONObject().apply {
                        put("id", "entry-1")
                        put("title", "Example")
                    }
                )
            )
        }

        assertEquals(
            VaultStorage.SaveResult.Success,
            VaultStorage.saveVault(
                context = context,
                vaultJson = updatedVault,
                kdfParams = unlock.kdfParams,
                salt = unlock.salt,
                key = unlock.key
            )
        )

        val reopened = VaultStorage.unlockVault(context, password())
        assertTrue(reopened is VaultStorage.UnlockResult.Success)
        reopened as VaultStorage.UnlockResult.Success

        val items = reopened.vaultJson.getJSONArray("items")
        assertEquals(1, items.length())
        assertEquals("entry-1", items.getJSONObject(0).getString("id"))
        assertEquals("Example", items.getJSONObject(0).getString("title"))
    }

    @Test
    fun unlockAfterTamperingAuthenticatedHeader_returnsAuthenticationFailed() {
        assertEquals(
            VaultStorage.CreateResult.Success,
            VaultStorage.createEmptyVault(context, password())
        )

        val vaultFile = context.getFileStreamPath("vault.dat")
        val outer = JSONObject(vaultFile.readText(StandardCharsets.UTF_8))
        val enc = outer.getJSONObject("enc")
        enc.put(
            "nonce_b64",
            Base64.getEncoder().encodeToString(ByteArray(VaultCryptoSpec.GCM_NONCE_LENGTH_BYTES) { 9 })
        )
        vaultFile.writeText(outer.toString(), StandardCharsets.UTF_8)

        val result = VaultStorage.unlockVault(context, password())

        assertEquals(VaultStorage.UnlockResult.AuthenticationFailed, result)
    }
}