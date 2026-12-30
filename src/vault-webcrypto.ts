// ============================================================================
// NULVEY BROWSER / EDGE WEBCRYPTO VAULT DECRYPTOR
// Pure, runtime-agnostic module (zero `node:*` imports).
// Supports AES-256-GCM (#k=<dek>) v1/v2 envelopes and PBKDF2-SHA256 passphrases.
// ============================================================================

export const VAULT_PBKDF2_ITERATIONS = 100_000;

export type VaultEnvelopeVersion = 1 | 2;
export const VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion = 2;
export const LEGACY_VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion = 1;

export function base64UrlToUint8Array(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const b64 = padded + '='.repeat(padLen);
  if (typeof atob === 'function') {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/**
 * Extracts the base64url DEK from a vault URL fragment, accepting both canonical
 * `#k=<dek>` links and legacy bare `#<dek>` links for backward compatibility.
 */
export function extractVaultDekFromFragment(rawFragmentOrUrl: string): string {
  const raw = String(rawFragmentOrUrl || '').trim();
  if (!raw) return '';
  const hashIdx = raw.indexOf('#');
  const fragment = (hashIdx >= 0 ? raw.slice(hashIdx + 1) : raw).trim();
  if (!fragment) return '';
  if (fragment.startsWith('k=')) {
    return fragment.slice(2).split('&')[0].trim();
  }
  return fragment.split('&')[0].trim();
}

/**
 * 100% client-side WebCrypto decryption of a Nulvey `<secret>` vault envelope.
 * The `#k=` fragment and optional passphrase never leave the client runtime.
 */
export async function decryptVaultPayloadWebCrypto(params: {
  ciphertext: string;
  iv: string;
  authTag: string;
  dekBase64Url: string;
  passphrase?: string;
  passphraseSalt?: string;
  /** Vault ID used as AAD for version-2 envelopes. */
  vaultId?: string;
  /** Envelope version (`1` legacy no-AAD, `2` AAD-bound). Unknown values throw. */
  version?: VaultEnvelopeVersion;
}): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment.');
  }

  if (
    params.version !== undefined &&
    params.version !== LEGACY_VAULT_ENVELOPE_VERSION &&
    params.version !== VAULT_ENVELOPE_VERSION
  ) {
    throw new Error('Unsupported vault envelope version: expected 1 or 2.');
  }

  const envelopeVersion = params.version ?? LEGACY_VAULT_ENVELOPE_VERSION;
  const useAad = envelopeVersion === VAULT_ENVELOPE_VERSION;
  if (useAad && !params.vaultId) {
    throw new Error('Vault ID is required to decrypt an AAD-bound vault envelope.');
  }

  const ivBytes = base64UrlToUint8Array(params.iv);
  const cipherBytes = base64UrlToUint8Array(params.ciphertext);
  const tagBytes = base64UrlToUint8Array(params.authTag);
  if (ivBytes.byteLength !== 12) {
    throw new Error('Invalid GCM IV length: expected 12 bytes.');
  }
  if (tagBytes.byteLength !== 16) {
    throw new Error('Invalid GCM authTag length: expected 16 bytes.');
  }

  // WebCrypto AES-GCM expects ciphertext || authTag concatenated
  const combined = new Uint8Array(cipherBytes.length + tagBytes.length);
  combined.set(cipherBytes, 0);
  combined.set(tagBytes, cipherBytes.length);

  let aesKey: CryptoKey;

  if (params.passphraseSalt) {
    const cleanPass = String(params.passphrase || '');
    if (!cleanPass) {
      throw new Error('PASSPHRASE_REQUIRED');
    }
    const saltBytes = base64UrlToUint8Array(params.passphraseSalt);
    const keyMaterialBytes = new TextEncoder().encode(
      `${cleanPass}:${params.dekBase64Url.trim()}`
    );
    try {
      const baseKey = await subtle.importKey('raw', keyMaterialBytes, 'PBKDF2', false, [
        'deriveKey',
      ]);
      aesKey = await subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBytes as unknown as BufferSource,
          iterations: VAULT_PBKDF2_ITERATIONS,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
    } finally {
      keyMaterialBytes.fill(0);
    }
  } else {
    const dekBytes = base64UrlToUint8Array(params.dekBase64Url.trim());
    try {
      if (dekBytes.byteLength !== 32) {
        throw new Error('Invalid #dek fragment: expected 256-bit key.');
      }
      aesKey = await subtle.importKey(
        'raw',
        dekBytes as unknown as BufferSource,
        { name: 'AES-GCM' },
        false,
        ['decrypt']
      );
    } finally {
      dekBytes.fill(0);
    }
  }

  const decryptOptions: {
    name: 'AES-GCM';
    iv: BufferSource;
    tagLength: number;
    additionalData?: BufferSource;
  } = {
    name: 'AES-GCM',
    iv: ivBytes as unknown as BufferSource,
    tagLength: 128,
  };
  if (useAad) {
    decryptOptions.additionalData = new TextEncoder().encode(`vault:${params.vaultId}`);
  }

  const plainBuffer = await subtle.decrypt(
    decryptOptions,
    aesKey,
    combined as unknown as BufferSource
  );
  const plainBytes = new Uint8Array(plainBuffer);
  try {
    return new TextDecoder().decode(plainBytes);
  } finally {
    plainBytes.fill(0);
  }
}
