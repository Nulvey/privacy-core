/**
 * Encrypted <secret> Vault Payload ready for database storage.
 * CRITICAL ZERO-KNOWLEDGE INVARIANT:
 * The 256-bit Data Encryption Key (`dek`) is NEVER included in `dbRecord`.
 * It is only returned inside the client URL fragment `#<base64url(dek)>`,
 * which browsers never transmit to HTTP servers.
 */
/**
 * Envelope versions:
 *   - `1` (legacy): AES-256-GCM ciphertext bound only to the per-secret DEK.
 *   - `2` (current): AES-256-GCM ciphertext additionally bound to the vaultId
 *     via authenticated additional data (AAD), so ciphertext cannot be replayed
 *     into a different vault context. Legacy version-1 records remain decryptable.
 */
export type VaultEnvelopeVersion = 1 | 2;
export declare const VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion;
export declare const LEGACY_VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion;
export interface EncryptedVaultRecord {
    vaultId: string;
    tenantId?: string;
    version?: VaultEnvelopeVersion;
    ciphertext: string;
    iv: string;
    authTag: string;
    ttl: number;
    createdAt: string;
    requiresPassphrase?: boolean;
    passphraseSalt?: string;
    passphraseHint?: string;
}
export interface SecretVaultOptions {
    ttlSeconds?: number;
    passphrase?: string;
    passphraseHint?: string;
    maxTtlSeconds?: number;
    allowPassphrase?: boolean;
    /** When true, wrap emitted `#k=` vault URLs in `<a href="...">...</a>` outside attributes/anchors. */
    wrapLinksInHtml?: boolean;
}
export declare function isInsideHtmlTagOrAnchor(source: string, offset: number): boolean;
export declare function formatVaultUrlAsHtmlLink(urlWithFragment: string): string;
export interface ExtractedSecretResult {
    sanitizedContent: string;
    vaultRecords: EncryptedVaultRecord[];
    clientLinks: Array<{
        vaultId: string;
        urlWithFragment: string;
        dekBase64Url: string;
        expiresInSeconds: number;
        requiresPassphrase?: boolean;
        passphraseHint?: string;
    }>;
}
export interface InboxScoreReport {
    score: number;
    verdict: 'EXCELLENT' | 'GOOD' | 'WARNING' | 'HIGH_SPAM_RISK';
    deductions: Array<{
        rule: string;
        points: number;
        detail: string;
    }>;
}
export interface ZeroKnowledgeWipeAttestation {
    wipedBuffers: string[];
    totalBytesZeroed: number;
    timestamp: string;
    verifiedZeroFilled: boolean;
    enclaveProtocol: 'NULVEY_BUFFER_WIPE_V1';
    zeroProofSignature: string;
}
/**
 * 1. Application-Level RAM Buffer Zero-Wipe (`buffer.fill(0)`) + HMAC Receipt
 * Overwrites all sensitive Buffer instances in-place with 0x00 bytes
 * inside a `try / finally` block before returning, and signs a deterministic
 * HMAC-SHA256 receipt. This is an application-level integrity receipt — NOT a
 * hardware TEE / Nitro Enclave attestation.
 *
 * Note: JavaScript strings are immutable in V8 and cannot be zeroed in place;
 * callers must keep sensitive plaintext inside `Buffer` instances where possible.
 */
export declare function wipeSensitiveBuffers(buffers: Record<string, Buffer | null | undefined>, attestationKey?: string): ZeroKnowledgeWipeAttestation;
/**
 * Verifies that a ZeroKnowledgeWipeAttestation HMAC matches the expected claim
 * using constant-time comparison (`crypto.timingSafeEqual`).
 */
export declare function verifyZeroWipeAttestation(attestation: ZeroKnowledgeWipeAttestation, attestationKey?: string): boolean;
/**
 * Compiles proprietary `@nulvey/enclave` named vault bindings (`{{zk_vault:slot_name}}`)
 * into inline `<secret>` blocks in RAM prior to AES-256-GCM fragment encryption.
 */
export declare function compileEnclaveVaultBindings(content: string, vaultBindings?: Record<string, string | {
    secret: string;
    ttl_seconds?: number;
}>): string;
/**
 * 2. Salted HMAC-SHA256 Blind-Index Log Generator
 * Computes `recipient_hash = HMAC_SHA256(recipient.trim().toLowerCase(), tenant.salt)`
 * Enables exact-match delivery log lookup per tenant without storing PII email addresses.
 */
export declare function computeRecipientBlindIndex(recipientEmail: string, tenantSalt: string): string;
/**
 * 3. Ephemeral `<secret>...</secret>` Self-Destruct Vault Parser & AES-256-GCM Encryptor
 * - Parses all `<secret>...</secret>` blocks in RAM.
 * - Generates a cryptographically random 256-bit `dek` (32 bytes) and 96-bit `iv` (12 bytes) per secret.
 * - Encrypts plaintext with `aes-256-gcm` and extracts the 128-bit authentication tag.
 * - Immediately zeroes the plaintext secret Buffer and DEK Buffer after encoding.
 * - Replaces `<secret>...</secret>` with `https://<dashboard_domain>/v/<uuid>#<base64url(dek)>`.
 */
export declare function extractAndEncryptSecrets(inputContent: string, dashboardDomain: string, nowEpochSeconds?: number, options?: SecretVaultOptions): ExtractedSecretResult;
/**
 * Helper to decrypt an AES-256-GCM vault payload using the client-held `#dek` fragment
 * (and optional PBKDF2 passphrase when `passphraseSalt` is set).
 */
export declare function decryptVaultPayloadWithDek(params: {
    ciphertext: string;
    iv: string;
    authTag: string;
    dekBase64Url: string;
    passphrase?: string;
    passphraseSalt?: string;
    /**
     * Vault ID used as authenticated additional data (AAD) for version-2 envelopes.
     * Required when decrypting an AAD-bound vault record.
     */
    vaultId?: string;
    /**
     * Envelope version. Defaults to `1` (legacy, no AAD). Version `2` requires `vaultId`
     * and verifies the ciphertext is bound to that vault via AAD.
     */
    version?: VaultEnvelopeVersion;
}): string;
/**
 * 4. RAM-Only `X-Inbox-Score` Spam & Deliverability Heuristic Analyzer
 * Inspects subject, HTML, and text in RAM before buffers are zeroed.
 */
export declare function computeRamInboxScore(params: {
    subject: string;
    html?: string;
    text?: string;
    from: string;
}): InboxScoreReport;
