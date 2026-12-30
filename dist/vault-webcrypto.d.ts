export declare const VAULT_PBKDF2_ITERATIONS = 100000;
export type VaultEnvelopeVersion = 1 | 2;
export declare const VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion;
export declare const LEGACY_VAULT_ENVELOPE_VERSION: VaultEnvelopeVersion;
export declare function base64UrlToUint8Array(b64url: string): Uint8Array;
/**
 * Extracts the base64url DEK from a vault URL fragment, accepting both canonical
 * `#k=<dek>` links and legacy bare `#<dek>` links for backward compatibility.
 */
export declare function extractVaultDekFromFragment(rawFragmentOrUrl: string): string;
/**
 * 100% client-side WebCrypto decryption of a Nulvey `<secret>` vault envelope.
 * The `#k=` fragment and optional passphrase never leave the client runtime.
 */
export declare function decryptVaultPayloadWebCrypto(params: {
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
}): Promise<string>;
