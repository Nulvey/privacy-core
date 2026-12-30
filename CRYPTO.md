# Cryptographic & Privacy Specification (`@nulvey/privacy-core`)

This document is the primitive manifest, wire-format specification, and threat boundary for Nulvey’s client-keyed `<secret>` burn vault, blind indexing, buffer-wipe receipt, and BYODB data-minimization layers.

## 1. Primitive Manifest

| Purpose | Algorithm / Construction | Parameters | Reference Implementation |
| --- | --- | --- | --- |
| Vault AEAD encryption | `AES-256-GCM` | 256-bit random DEK (32 B), 96-bit random IV (12 B), 128-bit auth tag (16 B) | `src/zero-knowledge.ts`, `src/vault-webcrypto.ts` |
| Vault AAD binding (v2) | UTF-8 string `vault:<vaultId>` | Mandatory on `version: 2`; prevents cross-vault ciphertext swap/replay | `src/zero-knowledge.ts`, `src/vault-webcrypto.ts`, `bin/verify-vault.mjs` |
| Optional passphrase KDF | `PBKDF2-HMAC-SHA256` | Input `${passphrase}:${dekBase64Url}`, 128-bit random salt (16 B), **`100,000` iterations**, 256-bit output | `src/zero-knowledge.ts`, `src/vault-webcrypto.ts` |
| Blind-index recipient log | `HMAC-SHA256` | Lowercased/trimmed recipient email keyed with per-tenant salt (`>= 8` chars) | `computeRecipientBlindIndex()` |
| Buffer-wipe receipt | `HMAC-SHA256` (`NULVEY_BUFFER_WIPE_V1`) | Canonical claim over protocol tag, buffer names, byte count, `verifiedZeroFilled`, ISO timestamp *(application-level receipt, NOT a hardware TEE/Nitro Enclave attestation)* | `wipeSensitiveBuffers()` / `verifyZeroWipeAttestation()` |
| Tag / MAC comparison | Constant-time equality | `crypto.timingSafeEqual` after strict byte-length check | `verifyZeroWipeAttestation()` |

## 2. Wire Format (Vault Envelope v2)

```json
{
  "vaultId": "<uuid-v4>",
  "version": 2,
  "ciphertext": "<base64url>",
  "iv": "<base64url, 12 bytes>",
  "authTag": "<base64url, 16 bytes>",
  "ttl": 1767097800,
  "createdAt": "2026-12-30T12:00:00.000Z",
  "requiresPassphrase": true,
  "passphraseSalt": "<base64url, 16 bytes (optional)>",
  "passphraseHint": "<optional hint <= 120 chars>"
}
```

- **Key placement invariant:** The 256-bit `dek` is placed exclusively in the URL fragment (`https://<host>/v/<vaultId>#k=<base64url(dek)>`) and is never included in the stored envelope JSON.
- **Version handling:** Only `version: 1` (legacy, no AAD) and `version: 2` (AAD `vault:<vaultId>`) are accepted across Node, WebCrypto, and the offline CLI. Unknown versions fail closed.
- **Deterministic test vectors:** Language-independent positive and negative vectors live in [`testvectors/vault-v2-vectors.json`](./testvectors/vault-v2-vectors.json) and are executed in CI against Node `crypto`, browser WebCrypto (`crypto.subtle`), and the offline CLI (`bin/verify-vault.mjs`).

## 3. Constant-Time & Memory Hygiene

- **Constant-time verification:** `verifyZeroWipeAttestation` validates HMAC digests via `crypto.timingSafeEqual` after length verification. AEAD decryption delegates tag checking to OpenSSL/BoringSSL (`node:crypto`) or the runtime’s native WebCrypto implementation (`crypto.subtle`).
- **Fail-closed receipt key:** `wipeSensitiveBuffers` and `verifyZeroWipeAttestation` throw if neither an explicit key (`>= 16` chars) nor `ENCLAVE_ATTESTATION_KEY` is supplied.
- **Buffer zeroing vs. V8 strings:** Sensitive `Buffer` / `Uint8Array` objects (`secretPlainBuf`, `dekBuf`, `derivedKeyBuf`, `decryptedBuf`, `keyMaterialBytes`, `plainBytes`) are overwritten with `0x00` inside `finally` blocks. JavaScript `string` values are immutable in V8 and cannot be overwritten in place; callers should minimize plaintext string lifetime.

## 4. Known Non-Goals & Trust Assumptions

1. **Design transparency, not runtime or hardware attestation:** Publishing this code lets security researchers inspect and fuzz-test the vault format, WebCrypto decryptor, and BYODB firewall. It does **not** prove which build runs on Nulvey’s servers at runtime, and `NULVEY_BUFFER_WIPE_V1` is an application-level HMAC receipt — not a hardware TEE / Nitro Enclave proof.
2. **Legacy v1 envelopes:** Kept read-compatible solely for pre-v2 envelopes; all newly created vaults use `version: 2` with mandatory AAD binding.
3. **Passphrase entropy:** `PBKDF2-HMAC-SHA256` at `100,000` iterations offers modest protection for low-entropy passphrases; high-entropy passphrases and server-side reveal attempt caps remain essential.
4. **No custom crypto primitives:** Every primitive delegates directly to Node.js `crypto` or WebCrypto `crypto.subtle`.
