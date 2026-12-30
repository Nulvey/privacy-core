import type { ByodbStoragePolicy } from './byodb-storage-policy';
export declare function maskSecretHintValue(raw?: string | null, defaultPrefix?: string): string;
export declare function sanitizeDomainRecordForByodb(raw: any): Record<string, any> | null;
export declare function sanitizeEmailRecordForByodb(raw: any): Record<string, any> | null;
export declare function sanitizeInboxRouteForByodb(raw: any): Record<string, any> | null;
export declare function sanitizeApiKeyForByodb(raw: any): Record<string, any> | null;
export declare function sanitizeWebhookForByodb(raw: any): Record<string, any> | null;
export interface SanitizeByodbOptions {
    /**
     * When true (all external BYODB providers + outbound UI sync payloads), strips all
     * non-allowlisted top-level fields (including `apiKeys`, `webhooks`, `teamMembers`,
     * `logs`, billing/quota, and AWS/BYOSES infra).
     */
    externalTarget?: boolean;
    /**
     * Optional per-workspace storage policy governing which non-sensitive collections
     * are synced to the customer's external BYODB.
     */
    storagePolicy?: ByodbStoragePolicy;
}
/**
 * Produces a minimized, secret-free workspace state object suitable for persisting
 * into a customer's external BYODB database (`postgresql`, `mongodb`, `supabase`,
 * `firebase`, `dynamodb`, `custom_http`) or browser backup export.
 */
export declare function sanitizeWorkspaceStateForByodb<T extends Record<string, any>>(rawState: T, options?: SanitizeByodbOptions): Record<string, any>;
import type { ByodbAttachmentMetadataEntry } from './byodb-attachment-policy';
export interface ByodbEmailArchiveRecord {
    emailId: string;
    workspaceId: string;
    direction: 'sending' | 'receiving';
    from: string;
    to: string[];
    cc?: string[];
    bcc?: string[];
    replyTo?: string[];
    subject: string;
    status: string;
    domain: string;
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
    attachmentsMeta?: ByodbAttachmentMetadataEntry[];
    createdAt: string;
    updatedAt?: string;
}
/**
 * Strips client-held `#k=` / `#dek` decryption fragments and unextracted `<secret>`
 * plaintext from email bodies before writing into customer BYODB storage.
 */
export declare function redactSecretVaultFragmentsFromText(raw: string): string;
/**
 * Normalizes and sanitizes a sent or received email record for customer BYODB storage
 * in `nulvey_email_archive`, scrubbing `#k=` vault decryption fragments and internal headers.
 */
export declare function sanitizeEmailArchiveRecordForByodb(raw: Record<string, any> | null | undefined, workspaceIdOverride?: string): ByodbEmailArchiveRecord | null;
