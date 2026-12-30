export type ByodbStoragePreset = 'emails_only' | 'emails_and_contacts' | 'full_workspace' | 'custom';
export type ByodbArchiveDirectionMode = 'both' | 'sending' | 'receiving';
export type ByodbArchiveContentMode = 'full' | 'text_only' | 'metadata_only';
export type ByodbDomainFilterMode = 'all' | 'allowlist' | 'blocklist';
export interface ByodbCollectionToggles {
    emails: boolean;
    inboxes: boolean;
    contacts: boolean;
    suppressions: boolean;
    templates: boolean;
    broadcasts: boolean;
    workflows: boolean;
    domains: boolean;
    properties: boolean;
    unsubscribeSettings: boolean;
}
export interface ByodbArchiveRules {
    enabled: boolean;
    directions: ByodbArchiveDirectionMode;
    contentMode: ByodbArchiveContentMode;
    includeHeaders: boolean;
    includeTags: boolean;
    includeAttachments: boolean;
    maxBodyKb: number;
    redactEmailsInHeaders: boolean;
    domainFilterMode: ByodbDomainFilterMode;
    domains: string[];
}
export interface ByodbRetentionPolicy {
    archiveDays: number | null;
    autoCleanupEnabled: boolean;
    lastCleanupAt?: string;
    lastCleanupDeletedCount?: number;
}
export interface ByodbStoragePolicy {
    preset: ByodbStoragePreset;
    collections: ByodbCollectionToggles;
    archive: ByodbArchiveRules;
    retention: ByodbRetentionPolicy;
}
/**
 * Security-critical items that stay STRICTLY inside Nulvey's own managed storage
 * and are NEVER written to customer BYODB databases under any preset or setting.
 */
export declare const BYODB_PLATFORM_ONLY_LOCKED_ITEMS: readonly [{
    readonly key: 'apiKeys';
    readonly label: 'API keys and hashes';
    readonly reason: 'Kept solely in Nulvey encrypted key store; never mirrored to external DBs.';
}, {
    readonly key: 'webhooks';
    readonly label: 'Webhooks and signing secrets';
    readonly reason: 'Webhook endpoints and HMAC secrets remain strictly on Nulvey.';
}, {
    readonly key: 'teamMembers';
    readonly label: 'Team members and roles';
    readonly reason: 'Access control stays inside Nulvey to prevent unauthorized tampering.';
}, {
    readonly key: 'vaultSecrets';
    readonly label: 'One-time secret links (#k= and <secret>)';
    readonly reason: 'Client keys and secret plaintext are stripped before any archive write.';
}, {
    readonly key: 'authCredentials';
    readonly label: 'Passwords, MFA seeds, and sessions';
    readonly reason: 'Authentication material never leaves Nulvey.';
}, {
    readonly key: 'httpLogs';
    readonly label: 'Raw HTTP logs, IPs, and billing state';
    readonly reason: 'Internal diagnostics and platform infrastructure remain Nulvey-only.';
}];
export declare const BYODB_COLLECTION_META: Array<{
    key: keyof ByodbCollectionToggles;
    label: string;
    description: string;
    topLevelKeys: string[];
}>;
export declare const BYODB_COLLECTION_PRESETS: Record<Exclude<ByodbStoragePreset, 'custom'>, ByodbCollectionToggles>;
export declare const BYODB_PRESET_LABELS: Record<Exclude<ByodbStoragePreset, 'custom'>, {
    title: string;
    subtitle: string;
}>;
export declare const BYODB_RETENTION_OPTIONS: Array<{
    value: number | null;
    label: string;
}>;
export declare function createDefaultByodbStoragePolicy(archiveEnabled?: boolean): ByodbStoragePolicy;
export declare function detectByodbPreset(collections: ByodbCollectionToggles): ByodbStoragePreset;
export declare function applyByodbPreset(preset: Exclude<ByodbStoragePreset, 'custom'>, current?: Partial<ByodbStoragePolicy>): ByodbStoragePolicy;
export declare function normalizeByodbDomainList(raw: unknown): string[];
export declare function normalizeByodbStoragePolicy(raw?: Partial<ByodbStoragePolicy> | null, fallbackArchiveEnabled?: boolean): ByodbStoragePolicy;
export declare function shouldArchiveEmailByPolicy(policy: ByodbStoragePolicy, meta: {
    direction?: 'sending' | 'receiving';
    domain?: string;
}): {
    allowed: boolean;
    reason?: string;
};
export declare function shapeArchiveRecordByPolicy<T extends {
    htmlBody: string | null;
    textBody: string | null;
    headers: Array<{
        key: string;
        value: string;
    }>;
    tags?: Array<{
        name: string;
        value: string;
    }>;
}>(policy: ByodbStoragePolicy, record: T): T;
export declare function buildSampleByodbPayloadPreview(policy: ByodbStoragePolicy): {
    workspaceCollections: string[];
    neverStored: string[];
    emailArchiveRow: Record<string, any> | null;
    retentionSummary: string;
};
