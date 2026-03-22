# Security Model

This document describes the security assumptions and behavior of the vault
format and cryptographic storage boundary implemented in `veilvault-core`.

This module covers the code responsible for key derivation, authenticated
encryption, vault envelope validation, and local file persistence. It does not
describe the full application.

---

## Scope

The trust boundary covered here includes:

- key derivation from the user's master password
- authenticated encryption and decryption of vault payloads
- deterministic AAD construction for vault metadata
- vault container validation and bounded parsing
- local vault file write semantics

The following are outside the scope of this document:

- UI behavior
- biometric convenience features
- decoy flows or session modes
- session lifecycle management
- licensing or billing

---

## Security Goals

The implementation is designed to:

- protect vault contents at rest
- detect vault tampering
- make offline password guessing more expensive
- reject malformed or unsupported vault files
- avoid partial or degraded decrypt states
- return bounded failure results without partial decrypt state

---

## Cryptographic Model

Vault keys are derived from the master password with Argon2id.

Vault payloads are encrypted with AES-256-GCM.

AAD is built deterministically from validated vault header fields. Those header
fields are then authenticated together with the ciphertext during encryption and
decryption.

Authentication fails if any authenticated input no longer matches the original
encryption state. That includes the derived key, nonce, ciphertext, or bound
header data.

At this layer, wrong password, tampering, and envelope or ciphertext corruption
are intentionally collapsed into the same authentication failure result.

---

## Parameter and Size Bounds

Vault ingestion is bounded.

The implementation enforces limits on:

- Argon2 memory and time parameters
- Argon2 parallelism
- salt length
- ciphertext size
- total vault file size

Files outside supported bounds are rejected before key derivation or decryption
is attempted.

These checks primarily exist to constrain accepted input and avoid unbounded
resource use during vault handling.

---

## Validation Model

Validation is layered:

- outer container parsing
- authenticated header validation
- ciphertext authentication during decryption
- minimal payload normalization after decrypt

The write path emits the current local vault format and accepts caller-supplied
parameters only within the supported write bounds enforced by this
implementation.

The read path accepts only vaults that fall within the supported local format
and parameter bounds.

---

## Failure Semantics

The implementation is intended to fail closed.

At this boundary:

- malformed or unsupported vault files are rejected
- authentication failures do not expose a more specific cause
- decryption does not return partial plaintext
- vault writes use best-effort replacement semantics

Atomicity and crash durability depend in part on the underlying filesystem and
platform behavior.

---

## Memory Considerations

Decrypted vault payloads are handled as UTF-8 JSON.

That process necessarily creates managed immutable `String` objects in JVM
memory which cannot be explicitly wiped.

Some transient byte arrays are wiped where practical, but memory hygiene is not
absolute in a managed runtime.

Derived keys and decrypted data are therefore best understood as protected by
process and device security assumptions, not by guaranteed zeroization.

---

## Threat Assumptions

This model assumes:

- the operating system and runtime are trustworthy
- the device is not rooted or otherwise system-compromised
- the process is not under active instrumentation or memory extraction
- the master password remains secret

Protection against a compromised runtime, an already-unlocked vault, or a fully
compromised device is out of scope.

---

## Non-Goals

This module does not attempt to provide:

- remote sync security
- cross-device vault portability guarantees
- account recovery
- protection against all physical extraction techniques

Its guarantees are limited to the local cryptographic storage boundary under the
assumptions stated above.
