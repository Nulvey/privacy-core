# @nulvey/privacy-core

Auditable, zero-dependency cryptographic vault core, offline `#k=` verifier CLI, BYODB data-minimization firewall, and least-privilege IAM / rules specs from **Nulvey**.

> **Honest scope caveat:** Open-sourcing these modules lets anyone inspect and verify Nulvey’s **vault cryptography, WebCrypto decryption, and BYODB stripping design**. It does **not** cryptographically prove which exact binary runs on Nulvey’s servers at runtime, and `wipeSensitiveBuffers()` produces an **application-level HMAC receipt** (`NULVEY_BUFFER_WIPE_V1`) — not a hardware TEE / Nitro Enclave attestation.

## What’s inside

| Path | Claim it backs up |
| --- | --- |
| [`src/zero-knowledge.ts`](./src/zero-knowledge.ts) | Client-keyed (`#k=`) one-time `<secret>` vault (`AES-256-GCM`, v2 AAD `vault:<id>`, optional `PBKDF2-HMAC-SHA256` at `100,000` iterations), `Buffer.fill(0)` wipe receipt (`timingSafeEqual`), and salted `HMAC-SHA256` recipient blind indexing. |
| [`src/vault-webcrypto.ts`](./src/vault-webcrypto.ts) | Pure, zero-`node:*` WebCrypto (`crypto.subtle`) browser/edge decryptor matching the server envelope byte-for-byte. |
| [`src/byodb-sanitizer.ts`](./src/byodb-sanitizer.ts) · [`byodb-storage-policy.ts`](./src/byodb-storage-policy.ts) · [`byodb-attachment-policy.ts`](./src/byodb-attachment-policy.ts) | Data-minimization firewall ensuring customer BYODB receives only allowlisted fields — never API keys, webhooks/signing secrets, team roles, `#k=` fragments, raw bodies, HTTP debug logs, or internal routing/DNS fields. |
| [`bin/verify-vault.mjs`](./bin/verify-vault.mjs) | Zero-network offline CLI decryptor/verifier for v1/v2 `#k=` vault envelopes. |
| [`CRYPTO.md`](./CRYPTO.md) · [`testvectors/`](./testvectors/) | Primitive manifest, wire-format spec, and deterministic positive/negative vault vectors. |
| [`specs/`](./specs/) | Public least-privilege cross-account CloudFormation templates (`nulvey-byoses-role.yaml`, `nulvey-byodb-dynamo-role.yaml` requiring `sts:ExternalId`) and default-deny `firestore.rules` (`allow read, write: if false;`). |

## Intentionally held back / private

- **Regex HTML sanitizer, MIME parser, and DSN parser** are intentionally held back from this release until post-launch fuzzing. In Nulvey’s web console, HTML sanitization is paired with a strict sandboxed `<iframe>` (`sandbox="allow-popups allow-popups-to-escape-sandbox"`, `referrerPolicy="no-referrer"`) as defense-in-depth — never regex alone.
- **Anti-abuse scoring thresholds, billing/quota enforcement, admin governance, compliance operations, and production server/edge orchestration** remain strictly private.

## Quick start

```bash
# Run the standalone crypto vector & BYODB firewall tests (Node 18+, zero deps)
npm test

# Verify & decrypt a #k= vault envelope completely offline (zero network calls)
node bin/verify-vault.mjs \
  --url "https://nulvey.nexatools.in/v/<uuid>#k=<dek>" \
  --file envelope.json

# Passphrase-protected vault (read via env var to avoid argv exposure)
VAULT_PASSPHRASE="your-passphrase" node bin/verify-vault.mjs \
  --url "https://nulvey.nexatools.in/v/<uuid>#k=<dek>" \
  --file envelope.json \
  --passphrase-env VAULT_PASSPHRASE
```

## Rebuild from source

```bash
npx esbuild src/index.ts --bundle --platform=node --target=node18 --format=esm \
  --packages=external --outfile=dist/index.mjs
npx tsc -p tsconfig.json
```

## Links

- Security overview: https://nulvey.nexatools.in/security
- Inbound ESMTP daemon (proof): [`nulvey/inbound-smtp`](https://github.com/nulvey/inbound-smtp)
- TypeScript SDK: [`nulvey/sdk`](https://github.com/nulvey/sdk)
- MCP server: [`nulvey/mcp`](https://github.com/nulvey/mcp)
- Report vulnerabilities: **support@nulvey.nexatools.in** (see [`SECURITY.md`](./SECURITY.md))

## License

MIT
