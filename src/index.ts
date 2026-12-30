/**
 * @nulvey/privacy-core — Zero-dependency vault cryptography, offline verifier,
 * BYODB data-minimization firewall, and least-privilege IAM/rules specs from Nulvey.
 *
 * Modules:
 *   - zero-knowledge: Client-keyed (`#k=`) AES-256-GCM (+ PBKDF2) vault crypto,
 *     app-level buffer zero-wipe HMAC receipt, and salted HMAC-SHA256 blind indexing.
 *   - vault-webcrypto: Pure WebCrypto (`crypto.subtle`) browser/edge decryptor.
 *   - byodb-sanitizer / byodb-storage-policy / byodb-attachment-policy:
 *     Data-minimization firewall and allowlist policy engine for customer BYODB.
 */

export * from './zero-knowledge';
export {
  VAULT_PBKDF2_ITERATIONS,
  base64UrlToUint8Array,
  extractVaultDekFromFragment,
  decryptVaultPayloadWebCrypto,
} from './vault-webcrypto';
export * from './byodb-sanitizer';
export * from './byodb-storage-policy';
export * from './byodb-attachment-policy';
