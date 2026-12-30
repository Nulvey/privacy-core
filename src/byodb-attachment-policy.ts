// Pure browser-safe BYODB encrypted attachment policy (zero `node:*` imports).
// Outbound attachments remain zero-retention RAM pass-through on every plan.
// Persistent attachment binaries are archived ONLY inside Customer BYODB, capped
// strictly per storage engine so document/item size limits are never violated.

export const MAX_BYODB_ATTACHMENTS_PER_EMAIL = 20;

export const BYODB_ATTACHMENT_BYTE_CAPS: Record<string, number> = {
  dynamodb: 200 * 1024, // 200 KB decoded (fits safely under 400 KB item cap after Base64 + AES-GCM envelope)
  firebase: 500 * 1024, // 500 KB decoded (fits safely under 1 MiB Firestore document cap)
  mongodb: 10 * 1024 * 1024, // 10 MB decoded (fits safely under 16 MiB BSON document cap)
  postgresql: 25 * 1024 * 1024, // 25 MB decoded (stored in dedicated nulvey_email_attachments table)
  supabase: 25 * 1024 * 1024, // 25 MB decoded (stored in dedicated nulvey_email_attachments table)
  custom_http: 5 * 1024 * 1024, // 5 MB decoded (safe HTTPS request payload cap)
  nulvey_disk: 0, // Never store attachment binaries on Nulvey's own disk or managed DB
};

export type ByodbAttachmentSkipReason =
  | 'storage_disabled'
  | 'empty_payload'
  | 'exceeds_engine_cap'
  | 'too_many_attachments';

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

export function resolveByodbAttachmentCapBytes(provider?: string | null): number {
  const key = String(provider || '').trim().toLowerCase();
  if (!key || !Object.prototype.hasOwnProperty.call(BYODB_ATTACHMENT_BYTE_CAPS, key)) {
    return 0;
  }
  return BYODB_ATTACHMENT_BYTE_CAPS[key];
}

export function evaluateAttachmentForByodbArchive(params: {
  provider?: string | null;
  sizeBytes: number;
  index?: number;
}): {
  allowed: boolean;
  capBytes: number;
  reason?: ByodbAttachmentSkipReason;
} {
  const capBytes = resolveByodbAttachmentCapBytes(params.provider);
  if (capBytes <= 0) {
    return { allowed: false, capBytes: 0, reason: 'storage_disabled' };
  }
  if ((params.index ?? 0) >= MAX_BYODB_ATTACHMENTS_PER_EMAIL) {
    return { allowed: false, capBytes, reason: 'too_many_attachments' };
  }
  if (!Number.isFinite(params.sizeBytes) || params.sizeBytes <= 0) {
    return { allowed: false, capBytes, reason: 'empty_payload' };
  }
  if (params.sizeBytes > capBytes) {
    return { allowed: false, capBytes, reason: 'exceeds_engine_cap' };
  }
  return { allowed: true, capBytes };
}
