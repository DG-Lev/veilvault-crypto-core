package com.codeveil.veilvault.vault

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets

object VaultPayload {

    fun createEmpty(): JSONObject {
        return JSONObject().apply {
            put("items", JSONArray())
        }
    }

    /**
     * Enforces the minimal structural contract at the crypto/storage boundary.
     * Full entry semantics are left to higher layers.
     */
    fun parseAndNormalize(plaintextBytes: ByteArray): JSONObject {
        val payload = JSONObject(plaintextBytes.toString(StandardCharsets.UTF_8))

        if (payload.has("items") && payload.optJSONArray("items") == null) {
            throw IllegalArgumentException("Invalid payload: items must be an array")
        }

        if (!payload.has("items")) {
            payload.put("items", JSONArray())
        }

        val items = payload.getJSONArray("items")
        for (i in 0 until items.length()) {
            if (items.optJSONObject(i) == null) {
                throw IllegalArgumentException("Invalid payload: items[$i] must be an object")
            }
        }

        return payload
    }
}
