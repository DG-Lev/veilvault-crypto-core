package com.codeveil.veilvault.vault

object Argon2Native {

    init {
        System.loadLibrary("veilargon2")
    }

    /**
     * Native code must validate inputs, enforce supported parameter bounds,
     * return exactly outLen bytes on success, and wipe temporary native buffers.
     */
    external fun deriveKeyArgon2id(
        passwordBytes: ByteArray,
        salt: ByteArray,
        mKiB: Int,
        t: Int,
        p: Int,
        outLen: Int,
        version: Int
    ): ByteArray
}


