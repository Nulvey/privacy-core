export declare const MAX_BYODB_ATTACHMENTS_PER_EMAIL = 20;
export declare const BYODB_ATTACHMENT_BYTE_CAPS: Record<string, number>;
export type ByodbAttachmentSkipReason = 'storage_disabled' | 'empty_payload' | 'exceeds_engine_cap' | 'too_many_attachments';
export interface ByodbAttachmentInput {
    filename: string;
    contentType?: string;
    content_type?: string;
    content?: string | Uint8Array;
    contentBase64?: string;
}
export interface ByodbAttachmentMetadataEntry {
    id: string;
    filename: string;
    contentType: string;
    sizeBytes: number;
    sha256?: string;
    archived: boolean;
    skippedReason?: ByodbAttachmentSkipReason;
}
export declare function resolveByodbAttachmentCapBytes(provider?: string | null): number;
export declare function evaluateAttachmentForByodbArchive(params: {
    provider?: string | null;
    sizeBytes: number;
    index?: number;
}): {
    allowed: boolean;
    capBytes: number;
    reason?: ByodbAttachmentSkipReason;
};
