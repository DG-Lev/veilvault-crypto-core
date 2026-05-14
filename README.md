# veilvault-core

![CI](https://github.com/DG-Lev/veilvault-crypto-core/actions/workflows/ci.yml/badge.svg)

`veilvault-core` contains the cryptographic vault format and local storage
boundary used by the VeilVault Android password manager.

It was split out of the main application so the vault format, key derivation,
authenticated encryption, and file handling code can be reviewed with less
application noise around it.

## Scope

This repository includes:

- Argon2id key derivation via JNI
- AES-256-GCM encryption and decryption
- deterministic AAD construction for vault headers
- vault container parsing and validation
- bounded vault file read and write orchestration

It does **not** include application code such as UI, autofill, billing, session
management, or sync.

## Purpose

This module exists to keep the cryptographic and persistence boundary small,
reviewable, and easier to audit independently from the rest of the app.

## Build

```bash
./gradlew :core:assembleDebug
```

## Test

```bash
./gradlew :core:testDebugUnitTest
```

## Third-party code

This repository vendors the Argon2 reference implementation used by the JNI bridge.
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for provenance and license details.

##  License

This repository is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
