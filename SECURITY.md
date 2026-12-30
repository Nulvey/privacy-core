# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a vulnerability or cryptographic flaw in `@nulvey/privacy-core`, email **support@nulvey.nexatools.in** with reproduction steps and impact (or use GitHub Private Vulnerability Reporting under the repository’s **Security** tab once enabled). Please do **not** open public issues for undisclosed vulnerabilities. We aim to acknowledge reports within 48 hours.

## Honest Design Boundaries

- **Design proof, not runtime or hardware attestation:** Publishing this code lets anyone inspect and verify our vault format, WebCrypto decryptor, and BYODB firewall; it does not prove which exact build runs on Nulvey’s servers. `NULVEY_BUFFER_WIPE_V1` is an application-level HMAC receipt, not a hardware TEE / Nitro Enclave proof.
- **V8 string immutability:** `wipeSensitiveBuffers()` and `decryptVaultPayloadWebCrypto()` overwrite Node `Buffer` / `Uint8Array` instances with `0x00` in place. JavaScript strings are immutable in V8 and rely on garbage collection.
- **Fail-closed defaults:**
  - `wipeSensitiveBuffers` / `verifyZeroWipeAttestation` throw if no key (`>= 16` chars) is supplied explicitly or via `ENCLAVE_ATTESTATION_KEY`.
  - `decryptVaultPayloadWithDek`, `decryptVaultPayloadWebCrypto`, and `bin/verify-vault.mjs` reject unknown envelope versions (only `1` and `2` allowed) and require `vaultId` for v2 AAD verification.
  - `bin/verify-vault.mjs` reads passphrases strictly via `--passphrase-env <VAR>` (never CLI argv) and caps envelope inputs at `1 MiB`.
  - `verifyZeroWipeAttestation` uses `crypto.timingSafeEqual` after length verification.
