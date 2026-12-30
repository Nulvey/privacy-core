# Changelog

## 1.0.0 — 2026-12-30

- Initial standalone public release of `@nulvey/privacy-core` focused on the high-trust proof core: `zero-knowledge` (Node AES-256-GCM + PBKDF2 vault & blind indexing), `vault-webcrypto` (pure browser/edge WebCrypto decryptor), and `byodb-sanitizer` / `byodb-storage-policy` / `byodb-attachment-policy`.
- Added offline `#k=` vault verifier/decryptor CLI (`bin/verify-vault.mjs`), `CRYPTO.md`, and deterministic positive/negative test vectors (`testvectors/vault-v2-vectors.json`).
- Bundled public least-privilege CloudFormation IAM templates (`nulvey-byoses-role.yaml`, `nulvey-byodb-dynamo-role.yaml`) and default-deny `firestore.rules` under `specs/`.
- Replaced internal label with honest application-level receipt tag `NULVEY_BUFFER_WIPE_V1`, required explicit/env receipt key (`>= 16` chars), and enforced strict v1/v2 envelope validation across Node, WebCrypto, and CLI.
- Intentionally held back regex-heavy HTML sanitization, MIME, and DSN parsers pending post-launch fuzzing.
