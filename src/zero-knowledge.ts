import crypto from 'node:crypto';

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
export const VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion = 2;
export const LEGACY_VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion = 1;

export interface EncryptedVaultRecord {
  vaultId: string;
  tenantId?: string;
  version?: VaultEnvelopeVersion; // defaults to 1 (legacy) when absent
  ciphertext: string; // base64url
  iv: string; // base64url (96-bit / 12 bytes)
  authTag: string; // base64url (128-bit / 16 bytes)
  ttl: number; // Unix epoch seconds (default now + 900 = 15 minutes; customizable 60s..604800s)
  createdAt: string;
  requiresPassphrase?: boolean;
  passphraseSalt?: string; // base64url (128-bit / 16 bytes) — never stores passphrase itself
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

export function isInsideHtmlTagOrAnchor(source: string, offset: number): boolean {
  const before = source.slice(0, offset);
  const lastLt = before.lastIndexOf('<');
  const lastGt = before.lastIndexOf('>');
  if (lastLt > lastGt) return true;
  const openAnchorMatches = Array.from(before.matchAll(/<a\b[^>]*>/gi));
  const lastOpen = openAnchorMatches[openAnchorMatches.length - 1];
  if (!lastOpen || /\/\s*>$/.test(lastOpen[0])) return false;
  const closeAnchorMatches = Array.from(before.matchAll(/<\/a\s*>/gi));
  const lastClose = closeAnchorMatches[closeAnchorMatches.length - 1];
  return (lastOpen.index ?? -1) > (lastClose?.index ?? -1);
}

export function formatVaultUrlAsHtmlLink(urlWithFragment: string): string {
  const safeUrl = urlWithFragment
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  return `<a href="${safeUrl}">${safeUrl}</a>`;
}

export interface ExtractedSecretResult {
  sanitizedContent: string;
  vaultRecords: EncryptedVaultRecord[];
  clientLinks: Array<{
    vaultId: string;
    urlWithFragment: string; // https://<dashboard_domain>/v/<uuid>#k=<base64url(dek)>
    dekBase64Url: string;
    expiresInSeconds: number;
    requiresPassphrase?: boolean;
    passphraseHint?: string;
  }>;
}

export interface InboxScoreReport {
  score: number; // 0 - 100
  verdict: 'EXCELLENT' | 'GOOD' | 'WARNING' | 'HIGH_SPAM_RISK';
  deductions: Array<{ rule: string; points: number; detail: string }>;
}

export interface ZeroKnowledgeWipeAttestation {
  wipedBuffers: string[];
  totalBytesZeroed: number;
  timestamp: string;
  verifiedZeroFilled: boolean;
  enclaveProtocol: 'NULVEY_BUFFER_WIPE_V1';
  zeroProofSignature: string;
}

function getEnclaveAttestationKey(explicitKey?: string): string {
  const key = (explicitKey ?? process.env.ENCLAVE_ATTESTATION_KEY ?? '').trim();
  if (key.length < 16) {
    throw new Error(
      'Attestation key required (minimum 16 characters): pass attestationKey explicitly or set ENCLAVE_ATTESTATION_KEY.'
    );
  }
  return key;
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
export function wipeSensitiveBuffers(
  buffers: Record<string, Buffer | null | undefined>,
  attestationKey?: string
): ZeroKnowledgeWipeAttestation {
  const wipedBuffers: string[] = [];
  let totalBytesZeroed = 0;
  let allZero = true;

  for (const [name, buf] of Object.entries(buffers)) {
    if (buf && Buffer.isBuffer(buf)) {
      const byteLength = buf.byteLength;
      buf.fill(0);
      // Verify every byte in the buffer is now 0x00
      for (let i = 0; i < buf.length; i++) {
        if (buf[i] !== 0) {
          allZero = false;
          break;
        }
      }
      wipedBuffers.push(name);
      totalBytesZeroed += byteLength;
    }
  }

  const timestamp = new Date().toISOString();
  const enclaveProtocol = 'NULVEY_BUFFER_WIPE_V1' as const;
  const canonicalClaim = `${enclaveProtocol}|${wipedBuffers.join(',')}|${totalBytesZeroed}|${allZero}|${timestamp}`;
  const zeroProofSignature = crypto
    .createHmac('sha256', getEnclaveAttestationKey(attestationKey))
    .update(canonicalClaim, 'utf8')
    .digest('hex');

  return {
    wipedBuffers,
    totalBytesZeroed,
    timestamp,
    verifiedZeroFilled: allZero,
    enclaveProtocol,
    zeroProofSignature,
  };
}

/**
 * Verifies that a ZeroKnowledgeWipeAttestation HMAC matches the expected claim
 * using constant-time comparison (`crypto.timingSafeEqual`).
 */
export function verifyZeroWipeAttestation(
  attestation: ZeroKnowledgeWipeAttestation,
  attestationKey?: string
): boolean {
  if (!attestation || !attestation.verifiedZeroFilled) return false;
  const canonicalClaim = `${attestation.enclaveProtocol}|${attestation.wipedBuffers.join(',')}|${attestation.totalBytesZeroed}|${attestation.verifiedZeroFilled}|${attestation.timestamp}`;
  const expectedSig = crypto
    .createHmac('sha256', getEnclaveAttestationKey(attestationKey))
    .update(canonicalClaim, 'utf8')
    .digest('hex');
  const providedSig = String(attestation.zeroProofSignature || '');
  const a = Buffer.from(expectedSig, 'utf8');
  const b = Buffer.from(providedSig, 'utf8');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

/**
 * Compiles proprietary `@nulvey/enclave` named vault bindings (`{{zk_vault:slot_name}}`)
 * into inline `<secret>` blocks in RAM prior to AES-256-GCM fragment encryption.
 */
export function compileEnclaveVaultBindings(
  content: string,
  vaultBindings?: Record<string, string | { secret: string; ttl_seconds?: number }>
): string {
  if (!content || !vaultBindings) return content;
  return content.replace(/\{\{zk_vault:([a-zA-Z0-9_-]+)\}\}/g, (fullMatch, slotName: string) => {
    const binding = vaultBindings[slotName];
    if (!binding) return fullMatch;
    const rawSecret = typeof binding === 'string' ? binding : binding.secret;
    // Prevent tag breakout (e.g. `</secret><script>...`) from injecting raw HTML outside the vault block.
    const safeSecret = String(rawSecret ?? '').replace(/<(\/?\s*secret\b)/gi, '&lt;$1');
    return `<secret>${safeSecret}</secret>`;
  });
}

/**
 * 2. Salted HMAC-SHA256 Blind-Index Log Generator
 * Computes `recipient_hash = HMAC_SHA256(recipient.trim().toLowerCase(), tenant.salt)`
 * Enables exact-match delivery log lookup per tenant without storing PII email addresses.
 */
export function computeRecipientBlindIndex(
  recipientEmail: string,
  tenantSalt: string
): string {
  if (!tenantSalt || tenantSalt.length < 8) {
    throw new Error('Zero-Knowledge invariant violation: tenant.salt must be at least 8 characters');
  }
  const normalized = recipientEmail.trim().toLowerCase();
  return crypto
    .createHmac('sha256', tenantSalt)
    .update(normalized, 'utf8')
    .digest('hex');
}

/**
 * 3. Ephemeral `<secret>...</secret>` Self-Destruct Vault Parser & AES-256-GCM Encryptor
 * - Parses all `<secret>...</secret>` blocks in RAM.
 * - Generates a cryptographically random 256-bit `dek` (32 bytes) and 96-bit `iv` (12 bytes) per secret.
 * - Encrypts plaintext with `aes-256-gcm` and extracts the 128-bit authentication tag.
 * - Immediately zeroes the plaintext secret Buffer and DEK Buffer after encoding.
 * - Replaces `<secret>...</secret>` with `https://<dashboard_domain>/v/<uuid>#<base64url(dek)>`.
 */
export function extractAndEncryptSecrets(
  inputContent: string,
  dashboardDomain: string,
  nowEpochSeconds: number = Math.floor(Date.now() / 1000),
  options?: SecretVaultOptions
): ExtractedSecretResult {
  const vaultRecords: EncryptedVaultRecord[] = [];
  const clientLinks: ExtractedSecretResult['clientLinks'] = [];
  const cleanDomain = dashboardDomain.replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const rawTtl =
    typeof options?.ttlSeconds === 'number' && Number.isFinite(options.ttlSeconds)
      ? Math.round(options.ttlSeconds)
      : 900;
  const maxAllowedTtl =
    typeof options?.maxTtlSeconds === 'number' && Number.isFinite(options.maxTtlSeconds)
      ? Math.max(60, Math.min(604800, Math.round(options.maxTtlSeconds)))
      : 604800;
  const clampedTtlSeconds = Math.max(60, Math.min(maxAllowedTtl, rawTtl)); // 1m up to plan cap (max 7d)
  const passphraseAllowed = options?.allowPassphrase !== false;
  const cleanPassphrase =
    passphraseAllowed && typeof options?.passphrase === 'string' && options.passphrase.trim().length > 0
      ? options.passphrase.trim()
      : '';
  const cleanHint =
    cleanPassphrase && typeof options?.passphraseHint === 'string'
      ? options.passphraseHint.trim().slice(0, 120)
      : undefined;

  const secretRegex = /<secret>([\s\S]*?)<\/secret>/gi;

  const sanitizedContent = inputContent.replace(
    secretRegex,
    (_fullMatch, rawSecret: string, offset: number, fullStr: string) => {
      const vaultId = crypto.randomUUID();
    const dekBuf = crypto.randomBytes(32); // 256-bit DEK
    const ivBuf = crypto.randomBytes(12); // 96-bit IV recommended for AES-GCM
    const secretPlainBuf = Buffer.from(rawSecret, 'utf8');
    let derivedKeyBuf: Buffer | null = null;
    let passphraseSaltBase64Url: string | undefined;

    try {
      const dekBase64Url = dekBuf.toString('base64url');
      let effectiveKeyBuf: Buffer = dekBuf;

      if (cleanPassphrase) {
        const saltBuf = crypto.randomBytes(16);
        passphraseSaltBase64Url = saltBuf.toString('base64url');
        // PBKDF2-HMAC-SHA256 matching browser WebCrypto `decryptVaultPayloadWebCrypto`
        derivedKeyBuf = crypto.pbkdf2Sync(
          `${cleanPassphrase}:${dekBase64Url}`,
          saltBuf,
          100_000,
          32,
          'sha256'
        );
        effectiveKeyBuf = derivedKeyBuf;
      }

      const cipher = crypto.createCipheriv('aes-256-gcm', effectiveKeyBuf, ivBuf);
      // Bind ciphertext to this specific vault via authenticated additional data.
      cipher.setAAD(Buffer.from(`vault:${vaultId}`, 'utf8'));
      const encryptedBuf = Buffer.concat([cipher.update(secretPlainBuf), cipher.final()]);
      const authTagBuf = cipher.getAuthTag();

      const ciphertextBase64Url = encryptedBuf.toString('base64url');
      const ivBase64Url = ivBuf.toString('base64url');
      const authTagBase64Url = authTagBuf.toString('base64url');

      const ttl = nowEpochSeconds + clampedTtlSeconds;

      vaultRecords.push({
        vaultId,
        version: VAULT_ENVELOPE_VERSION,
        ciphertext: ciphertextBase64Url,
        iv: ivBase64Url,
        authTag: authTagBase64Url,
        ttl,
        createdAt: new Date(nowEpochSeconds * 1000).toISOString(),
        ...(cleanPassphrase
          ? {
              requiresPassphrase: true,
              passphraseSalt: passphraseSaltBase64Url,
              passphraseHint: cleanHint,
            }
          : {}),
      });

      const urlWithFragment = `https://${cleanDomain}/v/${vaultId}#k=${dekBase64Url}`;
      clientLinks.push({
        vaultId,
        urlWithFragment,
        dekBase64Url,
        expiresInSeconds: clampedTtlSeconds,
        ...(cleanPassphrase
          ? {
              requiresPassphrase: true,
              passphraseHint: cleanHint,
            }
          : {}),
      });

      if (options?.wrapLinksInHtml && !isInsideHtmlTagOrAnchor(fullStr, offset)) {
        return formatVaultUrlAsHtmlLink(urlWithFragment);
      }
      return urlWithFragment;
    } finally {
      // Zero-wipe the plaintext secret buffer, raw DEK buffer, and derived key buffer in RAM immediately
      secretPlainBuf.fill(0);
      dekBuf.fill(0);
      if (derivedKeyBuf) derivedKeyBuf.fill(0);
    }
  });

  return {
    sanitizedContent,
    vaultRecords,
    clientLinks,
  };
}

/**
 * Helper to decrypt an AES-256-GCM vault payload using the client-held `#dek` fragment
 * (and optional PBKDF2 passphrase when `passphraseSalt` is set).
 */
export function decryptVaultPayloadWithDek(params: {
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
}): string {
  const dekBuf = Buffer.from(params.dekBase64Url, 'base64url');
  const ivBuf = Buffer.from(params.iv, 'base64url');
  const authTagBuf = Buffer.from(params.authTag, 'base64url');
  const ciphertextBuf = Buffer.from(params.ciphertext, 'base64url');
  let derivedKeyBuf: Buffer | null = null;

  if (
    params.version !== undefined &&
    params.version !== LEGACY_VAULT_ENVELOPE_VERSION &&
    params.version !== VAULT_ENVELOPE_VERSION
  ) {
    throw new Error(`Unsupported vault envelope version: expected 1 or 2.`);
  }
  const envelopeVersion = params.version ?? LEGACY_VAULT_ENVELOPE_VERSION;
  const useAad = envelopeVersion === VAULT_ENVELOPE_VERSION;
  if (useAad && !params.vaultId) {
    throw new Error('Vault ID is required to decrypt an AAD-bound vault envelope.');
  }

  try {
    if (dekBuf.byteLength !== 32) {
      throw new Error('Invalid DEK length: expected 256-bit (32-byte) key');
    }
    if (ivBuf.byteLength !== 12) {
      throw new Error('Invalid GCM IV length: expected 12 bytes');
    }
    if (authTagBuf.byteLength !== 16) {
      throw new Error('Invalid GCM authTag length: expected 16 bytes');
    }

    let keyBuf: Buffer = dekBuf;
    if (params.passphraseSalt) {
      if (!params.passphrase) {
        throw new Error('Passphrase required to unlock this vault.');
      }
      const saltBuf = Buffer.from(params.passphraseSalt, 'base64url');
      derivedKeyBuf = crypto.pbkdf2Sync(
        `${params.passphrase}:${params.dekBase64Url}`,
        saltBuf,
        100_000,
        32,
        'sha256'
      );
      keyBuf = derivedKeyBuf;
    }

    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, ivBuf, {
      authTagLength: 16,
    });
    decipher.setAuthTag(authTagBuf);
    if (useAad) {
      decipher.setAAD(Buffer.from(`vault:${params.vaultId}`, 'utf8'));
    }
    const decryptedBuf = Buffer.concat([decipher.update(ciphertextBuf), decipher.final()]);
    const plaintext = decryptedBuf.toString('utf8');
    decryptedBuf.fill(0);
    return plaintext;
  } finally {
    dekBuf.fill(0);
    if (derivedKeyBuf) derivedKeyBuf.fill(0);
  }
}

/**
 * 4. RAM-Only `X-Inbox-Score` Spam & Deliverability Heuristic Analyzer
 * Inspects subject, HTML, and text in RAM before buffers are zeroed.
 */
export function computeRamInboxScore(params: {
  subject: string;
  html?: string;
  text?: string;
  from: string;
}): InboxScoreReport {
  let score = 100;
  const deductions: InboxScoreReport['deductions'] = [];

  const subject = params.subject || '';
  const html = params.html || '';
  const text = params.text || '';

  // Check 1: All-caps shouting in subject
  const alphaChars = subject.replace(/[^a-zA-Z]/g, '');
  if (alphaChars.length >= 6 && alphaChars === alphaChars.toUpperCase()) {
    score -= 18;
    deductions.push({
      rule: 'SUBJECT_ALL_CAPS',
      points: 18,
      detail: 'Subject line is all uppercase, triggering spam filter penalties.',
    });
  }

  // Check 2: Excessive exclamation marks or spam trigger tokens
  if ((subject.match(/!/g) || []).length >= 2) {
    score -= 10;
    deductions.push({
      rule: 'EXCESSIVE_PUNCTUATION',
      points: 10,
      detail: 'Multiple exclamation marks in subject reduce inbox placement.',
    });
  }

  const spamKeywords = /\b(act now|100% free|guaranteed winner|urgent wire|click below immediately)\b/i;
  if (spamKeywords.test(subject) || spamKeywords.test(html) || spamKeywords.test(text)) {
    score -= 22;
    deductions.push({
      rule: 'HIGH_RISK_PHRASE',
      points: 22,
      detail: 'Contains high-risk promotional or phishing trigger phrasing.',
    });
  }

  // Check 3: Missing plain-text fallback when sending HTML
  if (html.trim().length > 0 && text.trim().length === 0) {
    score -= 8;
    deductions.push({
      rule: 'MISSING_TEXT_ALT',
      points: 8,
      detail: 'HTML payload provided without a multipart text/plain alternative.',
    });
  }

  // Check 4: Raw plaintext credentials left outside <secret> tags
  const unguardedSecretPattern = /\b(sk_live_[a-zA-Z0-9]{10,}|ghp_[a-zA-Z0-9]{15,}|AKIA[0-9A-Z]{16})\b/;
  if (unguardedSecretPattern.test(html) || unguardedSecretPattern.test(text)) {
    score -= 25;
    deductions.push({
      rule: 'UNGUARDED_CREDENTIAL_IN_BODY',
      points: 25,
      detail: 'Detected raw API key outside <secret> tags. Wrap sensitive credentials in <secret>...</secret>.',
    });
  }

  const clampedScore = Math.max(0, Math.min(100, score));
  let verdict: InboxScoreReport['verdict'] = 'EXCELLENT';
  if (clampedScore < 55) verdict = 'HIGH_SPAM_RISK';
  else if (clampedScore < 75) verdict = 'WARNING';
  else if (clampedScore < 90) verdict = 'GOOD';

  return {
    score: clampedScore,
    verdict,
    deductions,
  };
}
