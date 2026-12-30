// ============================================================================
// NULVEY BYODB STORAGE POLICY ENGINE
// Pure, runtime-agnostic module (zero `node:*` imports) shared across client and server runtimes.
// ============================================================================

export type ByodbStoragePreset =
  | 'emails_only'
  | 'emails_and_contacts'
  | 'full_workspace'
  | 'custom';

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
export const BYODB_PLATFORM_ONLY_LOCKED_ITEMS = [
  {
    key: 'apiKeys',
    label: 'API keys and hashes',
    reason: 'Kept solely in Nulvey encrypted key store; never mirrored to external DBs.',
  },
  {
    key: 'webhooks',
    label: 'Webhooks and signing secrets',
    reason: 'Webhook endpoints and HMAC secrets remain strictly on Nulvey.',
  },
  {
    key: 'teamMembers',
    label: 'Team members and roles',
    reason: 'Access control stays inside Nulvey to prevent unauthorized tampering.',
  },
  {
    key: 'vaultSecrets',
    label: 'One-time secret links (#k= and <secret>)',
    reason: 'Client keys and secret plaintext are stripped before any archive write.',
  },
  {
    key: 'authCredentials',
    label: 'Passwords, MFA seeds, and sessions',
    reason: 'Authentication material never leaves Nulvey.',
  },
  {
    key: 'httpLogs',
    label: 'Raw HTTP logs, IPs, and billing state',
    reason: 'Internal diagnostics and platform infrastructure remain Nulvey-only.',
  },
] as const;

export const BYODB_COLLECTION_META: Array<{
  key: keyof ByodbCollectionToggles;
  label: string;
  description: string;
  topLevelKeys: string[];
}> = [
  {
    key: 'emails',
    label: 'Email delivery metadata',
    description: 'Status, timestamps, recipients, and bounce diagnostics.',
    topLevelKeys: ['emails'],
  },
  {
    key: 'inboxes',
    label: 'Inbox routes',
    description: 'Inbound mailbox addresses, folders, and read state.',
    topLevelKeys: ['inboxRoutes'],
  },
  {
    key: 'contacts',
    label: 'Audience contacts',
    description: 'Subscriber addresses, names, topics, and opt-in state.',
    topLevelKeys: ['contacts'],
  },
  {
    key: 'suppressions',
    label: 'Suppression list',
    description: 'Blocked, bounced, and unsubscribed addresses.',
    topLevelKeys: ['suppressions'],
  },
  {
    key: 'templates',
    label: 'Email templates',
    description: 'Reusable template HTML, subjects, and categories.',
    topLevelKeys: ['templates'],
  },
  {
    key: 'broadcasts',
    label: 'Broadcasts',
    description: 'Campaign metadata, subjects, and recipient counts.',
    topLevelKeys: ['broadcasts'],
  },
  {
    key: 'workflows',
    label: 'Automations',
    description: 'Workflow triggers, step outlines, and run status.',
    topLevelKeys: ['workflows'],
  },
  {
    key: 'domains',
    label: 'Domains and DNS status',
    description: 'Verified hostnames and public DNS records (no private keys).',
    topLevelKeys: ['domainRecords', 'connectedDomains', 'verifiedDomains'],
  },
  {
    key: 'properties',
    label: 'Custom properties',
    description: 'Contact attribute schemas and fallback values.',
    topLevelKeys: ['properties'],
  },
  {
    key: 'unsubscribeSettings',
    label: 'Unsubscribe branding',
    description: 'Brand title and preference note copy.',
    topLevelKeys: ['unsubscribeSettings'],
  },
];

export const BYODB_COLLECTION_PRESETS: Record<
  Exclude<ByodbStoragePreset, 'custom'>,
  ByodbCollectionToggles
> = {
  emails_only: {
    emails: true,
    inboxes: true,
    contacts: false,
    suppressions: false,
    templates: false,
    broadcasts: false,
    workflows: false,
    domains: false,
    properties: false,
    unsubscribeSettings: false,
  },
  emails_and_contacts: {
    emails: true,
    inboxes: true,
    contacts: true,
    suppressions: true,
    templates: true,
    broadcasts: false,
    workflows: false,
    domains: false,
    properties: false,
    unsubscribeSettings: false,
  },
  full_workspace: {
    emails: true,
    inboxes: true,
    contacts: true,
    suppressions: true,
    templates: true,
    broadcasts: true,
    workflows: true,
    domains: true,
    properties: true,
    unsubscribeSettings: true,
  },
};

export const BYODB_PRESET_LABELS: Record<
  Exclude<ByodbStoragePreset, 'custom'>,
  { title: string; subtitle: string }
> = {
  emails_only: {
    title: 'Emails only',
    subtitle: 'Store only email delivery metadata and inbox routes.',
  },
  emails_and_contacts: {
    title: 'Emails & contacts',
    subtitle: 'Recommended default: emails, inboxes, contacts, suppressions, and templates.',
  },
  full_workspace: {
    title: 'Full workspace',
    subtitle: 'Store all non-sensitive collections. API keys, webhooks, and team stay on Nulvey.',
  },
};

export const BYODB_RETENTION_OPTIONS: Array<{ value: number | null; label: string }> = [
  { value: null, label: 'Keep forever' },
  { value: 7, label: '7 days' },
  { value: 30, label: '30 days' },
  { value: 90, label: '90 days' },
  { value: 180, label: '180 days' },
  { value: 365, label: '1 year' },
];

export function createDefaultByodbStoragePolicy(
  archiveEnabled: boolean = true
): ByodbStoragePolicy {
  return {
    preset: 'emails_and_contacts',
    collections: { ...BYODB_COLLECTION_PRESETS.emails_and_contacts },
    archive: {
      enabled: archiveEnabled,
      directions: 'both',
      contentMode: 'full',
      includeHeaders: true,
      includeTags: true,
      includeAttachments: true,
      maxBodyKb: 512,
      redactEmailsInHeaders: false,
      domainFilterMode: 'all',
      domains: [],
    },
    retention: {
      archiveDays: null,
      autoCleanupEnabled: false,
    },
  };
}

export function detectByodbPreset(collections: ByodbCollectionToggles): ByodbStoragePreset {
  const keys = Object.keys(BYODB_COLLECTION_PRESETS.emails_and_contacts) as Array<
    keyof ByodbCollectionToggles
  >;
  for (const preset of ['emails_only', 'emails_and_contacts', 'full_workspace'] as const) {
    const target = BYODB_COLLECTION_PRESETS[preset];
    if (keys.every((k) => Boolean(collections[k]) === Boolean(target[k]))) {
      return preset;
    }
  }
  return 'custom';
}

export function applyByodbPreset(
  preset: Exclude<ByodbStoragePreset, 'custom'>,
  current?: Partial<ByodbStoragePolicy>
): ByodbStoragePolicy {
  const base = normalizeByodbStoragePolicy(current);
  return {
    ...base,
    preset,
    collections: { ...BYODB_COLLECTION_PRESETS[preset] },
  };
}

export function normalizeByodbDomainList(raw: unknown): string[] {
  const list = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
    ? raw.split(/[\s,;]+/)
    : [];
  const out = new Set<string>();
  for (const entry of list) {
    const dom = String(entry || '')
      .trim()
      .toLowerCase()
      .replace(/^@+/, '')
      .replace(/[^a-z0-9.-]/g, '');
    if (dom && dom.includes('.') && dom.length <= 128) {
      out.add(dom);
      if (out.size >= 50) break;
    }
  }
  return Array.from(out).sort();
}

export function normalizeByodbStoragePolicy(
  raw?: Partial<ByodbStoragePolicy> | null,
  fallbackArchiveEnabled?: boolean
): ByodbStoragePolicy {
  const defaults = createDefaultByodbStoragePolicy(fallbackArchiveEnabled !== false);
  if (!raw || typeof raw !== 'object') return defaults;

  const rawCols = (raw.collections && typeof raw.collections === 'object'
    ? raw.collections
    : {}) as Partial<ByodbCollectionToggles>;
  const collections: ByodbCollectionToggles = {
    emails: rawCols.emails !== undefined ? Boolean(rawCols.emails) : defaults.collections.emails,
    inboxes: rawCols.inboxes !== undefined ? Boolean(rawCols.inboxes) : defaults.collections.inboxes,
    contacts: rawCols.contacts !== undefined ? Boolean(rawCols.contacts) : defaults.collections.contacts,
    suppressions:
      rawCols.suppressions !== undefined
        ? Boolean(rawCols.suppressions)
        : defaults.collections.suppressions,
    templates:
      rawCols.templates !== undefined ? Boolean(rawCols.templates) : defaults.collections.templates,
    broadcasts:
      rawCols.broadcasts !== undefined
        ? Boolean(rawCols.broadcasts)
        : defaults.collections.broadcasts,
    workflows:
      rawCols.workflows !== undefined ? Boolean(rawCols.workflows) : defaults.collections.workflows,
    domains: rawCols.domains !== undefined ? Boolean(rawCols.domains) : defaults.collections.domains,
    properties:
      rawCols.properties !== undefined
        ? Boolean(rawCols.properties)
        : defaults.collections.properties,
    unsubscribeSettings:
      rawCols.unsubscribeSettings !== undefined
        ? Boolean(rawCols.unsubscribeSettings)
        : defaults.collections.unsubscribeSettings,
  };

  const rawArch = (raw.archive && typeof raw.archive === 'object'
    ? raw.archive
    : {}) as Partial<ByodbArchiveRules>;
  const directions: ByodbArchiveDirectionMode =
    rawArch.directions === 'sending' || rawArch.directions === 'receiving'
      ? rawArch.directions
      : 'both';
  const contentMode: ByodbArchiveContentMode =
    rawArch.contentMode === 'text_only' || rawArch.contentMode === 'metadata_only'
      ? rawArch.contentMode
      : 'full';
  const domainFilterMode: ByodbDomainFilterMode =
    rawArch.domainFilterMode === 'allowlist' || rawArch.domainFilterMode === 'blocklist'
      ? rawArch.domainFilterMode
      : 'all';
  const rawMaxKb = Number(rawArch.maxBodyKb ?? defaults.archive.maxBodyKb);
  const maxBodyKb = Number.isFinite(rawMaxKb)
    ? Math.max(16, Math.min(512, Math.floor(rawMaxKb)))
    : 512;

  const archive: ByodbArchiveRules = {
    enabled:
      rawArch.enabled !== undefined
        ? Boolean(rawArch.enabled)
        : fallbackArchiveEnabled !== undefined
        ? fallbackArchiveEnabled !== false
        : defaults.archive.enabled,
    directions,
    contentMode,
    includeHeaders:
      rawArch.includeHeaders !== undefined
        ? Boolean(rawArch.includeHeaders)
        : defaults.archive.includeHeaders,
    includeTags:
      rawArch.includeTags !== undefined ? Boolean(rawArch.includeTags) : defaults.archive.includeTags,
    includeAttachments:
      rawArch.includeAttachments !== undefined
        ? Boolean(rawArch.includeAttachments)
        : defaults.archive.includeAttachments,
    maxBodyKb,
    redactEmailsInHeaders: Boolean(rawArch.redactEmailsInHeaders),
    domainFilterMode,
    domains: normalizeByodbDomainList(rawArch.domains),
  };

  const rawRet = (raw.retention && typeof raw.retention === 'object'
    ? raw.retention
    : {}) as Partial<ByodbRetentionPolicy>;
  let archiveDays: number | null = null;
  if (rawRet.archiveDays !== null && rawRet.archiveDays !== undefined) {
    const n = Number(rawRet.archiveDays);
    if (Number.isFinite(n) && n >= 1) {
      archiveDays = Math.min(3650, Math.floor(n));
    }
  }
  const retention: ByodbRetentionPolicy = {
    archiveDays,
    autoCleanupEnabled: archiveDays !== null ? Boolean(rawRet.autoCleanupEnabled) : false,
    ...(typeof rawRet.lastCleanupAt === 'string' && rawRet.lastCleanupAt
      ? { lastCleanupAt: rawRet.lastCleanupAt }
      : {}),
    ...(typeof rawRet.lastCleanupDeletedCount === 'number' &&
    Number.isFinite(rawRet.lastCleanupDeletedCount)
      ? { lastCleanupDeletedCount: Math.max(0, Math.floor(rawRet.lastCleanupDeletedCount)) }
      : {}),
  };

  return {
    preset: detectByodbPreset(collections),
    collections,
    archive,
    retention,
  };
}

export function shouldArchiveEmailByPolicy(
  policy: ByodbStoragePolicy,
  meta: { direction?: 'sending' | 'receiving'; domain?: string }
): { allowed: boolean; reason?: string } {
  if (!policy.archive.enabled) {
    return { allowed: false, reason: 'archive_disabled' };
  }
  const dir = meta.direction || 'sending';
  if (policy.archive.directions === 'sending' && dir !== 'sending') {
    return { allowed: false, reason: 'direction_filtered' };
  }
  if (policy.archive.directions === 'receiving' && dir !== 'receiving') {
    return { allowed: false, reason: 'direction_filtered' };
  }
  const dom = String(meta.domain || '').trim().toLowerCase();
  if (policy.archive.domainFilterMode === 'allowlist') {
    if (policy.archive.domains.length === 0 || !dom || !policy.archive.domains.includes(dom)) {
      return { allowed: false, reason: 'domain_not_allowlisted' };
    }
  } else if (policy.archive.domainFilterMode === 'blocklist') {
    if (dom && policy.archive.domains.includes(dom)) {
      return { allowed: false, reason: 'domain_blocklisted' };
    }
  }
  return { allowed: true };
}

function redactEmailsInString(raw: string): string {
  return String(raw || '').replace(
    /([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g,
    '$1***@$2'
  );
}

export function shapeArchiveRecordByPolicy<
  T extends {
    htmlBody: string | null;
    textBody: string | null;
    headers: Array<{ key: string; value: string }>;
    tags?: Array<{ name: string; value: string }>;
  }
>(policy: ByodbStoragePolicy, record: T): T {
  const maxChars = Math.max(16_384, Math.min(524_288, policy.archive.maxBodyKb * 1024));
  let htmlBody = record.htmlBody;
  let textBody = record.textBody;

  if (policy.archive.contentMode === 'metadata_only') {
    htmlBody = null;
    textBody = null;
  } else if (policy.archive.contentMode === 'text_only') {
    htmlBody = null;
    textBody = typeof textBody === 'string' ? textBody.slice(0, maxChars) : null;
  } else {
    htmlBody = typeof htmlBody === 'string' ? htmlBody.slice(0, maxChars) : null;
    textBody = typeof textBody === 'string' ? textBody.slice(0, maxChars) : null;
  }

  let headers = policy.archive.includeHeaders && Array.isArray(record.headers) ? record.headers : [];
  if (policy.archive.redactEmailsInHeaders && headers.length > 0) {
    headers = headers.map((h) => ({
      key: h.key,
      value: redactEmailsInString(h.value),
    }));
  }

  const tags = policy.archive.includeTags && Array.isArray(record.tags) ? record.tags : [];

  return {
    ...record,
    htmlBody,
    textBody,
    headers,
    tags,
  };
}

export function buildSampleByodbPayloadPreview(policy: ByodbStoragePolicy): {
  workspaceCollections: string[];
  neverStored: string[];
  emailArchiveRow: Record<string, any> | null;
  retentionSummary: string;
} {
  const workspaceCollections: string[] = [];
  for (const meta of BYODB_COLLECTION_META) {
    if (policy.collections[meta.key]) {
      workspaceCollections.push(...meta.topLevelKeys);
    }
  }

  const emailArchiveRow = policy.archive.enabled
    ? {
        email_id: 'inb_0194b8f1a9c2',
        direction: policy.archive.directions === 'sending' ? 'sending' : 'receiving',
        from_addr: 'sender@example.com',
        to_addrs: ['support@yourdomain.com'],
        subject: 'Invoice receipt',
        domain: 'yourdomain.com',
        html_body:
          policy.archive.contentMode === 'full'
            ? '<p>Receipt attached...</p>'
            : null,
        text_body:
          policy.archive.contentMode === 'metadata_only'
            ? null
            : 'Receipt attached...',
        headers_json: policy.archive.includeHeaders
          ? [
              {
                key: 'Reply-To',
                value: policy.archive.redactEmailsInHeaders
                  ? 's***@example.com'
                  : 'sender@example.com',
              },
            ]
          : [],
        tags_json: policy.archive.includeTags ? [{ name: 'type', value: 'receipt' }] : [],
        attachments_stored: policy.archive.includeAttachments,
        secret_fragments: 'ALWAYS_REDACTED',
      }
    : null;

  const retentionSummary =
    policy.retention.archiveDays === null
      ? 'Keep forever'
      : policy.retention.autoCleanupEnabled
      ? `Auto-delete after ${policy.retention.archiveDays} days`
      : `${policy.retention.archiveDays} days (manual cleanup only)`;

  return {
    workspaceCollections,
    neverStored: BYODB_PLATFORM_ONLY_LOCKED_ITEMS.map((item) => item.key),
    emailArchiveRow,
    retentionSummary,
  };
}
