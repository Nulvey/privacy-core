// ============================================================================
// NULVEY BYODB DATA-MINIMIZATION & SECRET-STRIPPING FIREWALL
// Pure TypeScript module (zero Node-only imports) shared across client and server runtimes.
//
// Ensures Customer BYODB databases (PostgreSQL, MongoDB, Supabase, Firebase,
// DynamoDB, Custom HTTP) receive ONLY allowed, non-sensitive workspace data — NEVER:
//   - API keys (neither raw tokens nor masked prefixes — Nulvey-only)
//   - Webhooks and HMAC signing secrets (Nulvey-only)
//   - Team members and roles (Nulvey-only)
//   - Zero-knowledge vault decryption URL fragments (`#k=...` / `urlWithFragment`)
//   - Raw email HTML/plain bodies, SMTP/SES headers, or internal `sesMessageId`
//   - Raw API HTTP request/response debug `logs` (IPs, tokens, payloads)
//   - Nulvey internal routing/AWS/DNS infra fields (`PK`, `SK`, `byoses`,
//     `signing_hosted_zone`, `dkim_private_key*`, `cloudflare_token`, `region`,
//     `domain_connect` crypto tokens, server billing/quota/trust internals)
// ============================================================================
import type { ByodbStoragePolicy } from './byodb-storage-policy';

const FORBIDDEN_RECURSIVE_KEYS = new Set([
  'pk',
  'sk',
  'salt',
  'key_hash',
  'hash',
  'fulltoken',
  'full_token',
  'tokensecret',
  'urlwithfragment',
  'url_with_fragment',
  'signingsecret',
  'signing_secret',
  'dkim_private_key',
  'dkim_private_key_encrypted',
  'signing_hosted_zone',
  'cloudflare_token',
  'cloudflaretoken',
  'bind_secret',
  'bindsecret',
  'api_token',
  'apitoken',
  'key_secret',
  'keysecret',
  'credentials_encrypted',
  'passwordhash',
  'password_hash',
  'mfasecret',
  'mfa_secret',
  'sessiontoken',
  'session_token',
  'postgresurl',
  'postgres_url',
  'mongouri',
  'mongo_uri',
  'supabasekey',
  'supabase_key',
  'awsaccesskeyid',
  'aws_access_key_id',
  'awssecretaccesskey',
  'aws_secret_access_key',
  'httpauthtoken',
  'http_auth_token',
  'byoses',
  'byoses_active',
  'sesmessageid',
  'ses_message_id',
  'htmlpreview',
  'htmlsource',
  'plaintext',
  'bodyhtml',
  'requestbody',
  'responsebody',
  'ipaddress',
  'useragent',
  'externalid',
  'external_id',
  'rolearn',
  'role_arn',
  'awsrolearn',
  'aws_role_arn',
  'awsexternalid',
  'aws_external_id',
  'apikey',
  'api_key',
  'access_token',
  'accesstoken',
  'refresh_token',
  'refreshtoken',
  'private_key',
  'privatekey',
  'client_secret',
  'clientsecret',
  'authorization',
  'cookie',
]);

const ALLOWED_EXTERNAL_TOP_LEVEL_KEYS = new Set([
  'workspaceId',
  'updatedAt',
  'deletedIds',
  'domainRecords',
  'connectedDomains',
  'verifiedDomains',
  'inboxRoutes',
  'emails',
  'templates',
  'broadcasts',
  'workflows',
  'contacts',
  'properties',
  'suppressions',
  'unsubscribeSettings',
]);

function pickFields(
  obj: Record<string, any> | null | undefined,
  allowedKeys: readonly string[]
): Record<string, any> {
  if (!obj || typeof obj !== 'object') return {};
  const out: Record<string, any> = {};
  for (const key of allowedKeys) {
    if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) {
      out[key] = obj[key];
    }
  }
  return out;
}

function scrubForbiddenKeysDeep(value: any, depth: number = 0): any {
  if (depth > 8 || value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubForbiddenKeysDeep(item, depth + 1));
  }
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_RECURSIVE_KEYS.has(k.toLowerCase())) continue;
    out[k] = scrubForbiddenKeysDeep(v, depth + 1);
  }
  return out;
}

export function maskSecretHintValue(raw?: string | null, defaultPrefix: string = '****'): string {
  const clean = String(raw || '').trim();
  if (!clean) return `${defaultPrefix}••••••••••••`;
  if (clean.includes('••••')) return clean.slice(0, 32);
  if (clean.length <= 10) return `${defaultPrefix}••••••••••••`;
  return `${clean.slice(0, 10)}••••••••••••`;
}

function sanitizeDnsRecordForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object') return null;
  return pickFields(raw, [
    'id',
    'category',
    'type',
    'name',
    'relativeName',
    'value',
    'ttl',
    'priority',
    'status',
  ]);
}

export function sanitizeDomainRecordForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object') return null;
  const domainName = String(raw.domain_name || '').trim().toLowerCase();
  if (!domainName) return null;
  const safe = pickFields(raw, [
    'domain_id',
    'domain_name',
    'status',
    'dkim_status',
    'spf_status',
    'dmarc_status',
    'mx_status',
    'dkim_selector',
    'dkim_tokens',
    'dkim_public_key',
    'spf_value',
    'dmarc_value',
    'click_tracking',
    'open_tracking',
    'tls_mode',
    'privacy_retention_mode',
    'created_at',
    'verified_at',
    'last_checked_at',
  ]);
  if (Array.isArray(raw.dns_records)) {
    safe.dns_records = raw.dns_records
      .map(sanitizeDnsRecordForByodb)
      .filter(Boolean);
  }
  return safe;
}

export function sanitizeEmailRecordForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object' || !raw.id) return null;
  const safe = pickFields(raw, [
    'id',
    'direction',
    'from',
    'to',
    'subject',
    'domain',
    'status',
    'bounceType',
    'bounceCode',
    'bounceReason',
    'bouncedAt',
    'isBounceDsn',
    'dsnFailedRecipients',
    'dsnLinkedOutboundId',
    'createdAt',
    'relativeTime',
    'apiKeyName',
  ]);

  if (Array.isArray(raw.secrets)) {
    safe.secrets = raw.secrets
      .filter((s: any) => s && typeof s === 'object')
      .map((s: any) =>
        pickFields(s, [
          'vaultId',
          'label',
          'status',
          'expiresIn',
          'openedAt',
          'requiresPassphrase',
          'passphraseHint',
        ])
      );
  } else {
    safe.secrets = [];
  }

  if (Array.isArray(raw.events)) {
    safe.events = raw.events
      .filter((ev: any) => ev && typeof ev === 'object')
      .slice(-25)
      .map((ev: any) => {
        const picked = pickFields(ev, ['id', 'label', 'detail', 'timestamp']);
        if (typeof picked.detail === 'string') {
          picked.detail = redactSecretVaultFragmentsFromText(picked.detail);
        }
        return picked;
      });
  } else {
    safe.events = [];
  }

  if (raw.insights && typeof raw.insights === 'object') {
    const ins = pickFields(raw.insights, [
      'score',
      'htmlBytes',
      'needsAttentionCount',
      'possibleImprovementsCount',
      'doingGreatCount',
    ]);
    if (Array.isArray(raw.insights.checks)) {
      ins.checks = raw.insights.checks
        .filter((chk: any) => chk && typeof chk === 'object')
        .slice(0, 24)
        .map((chk: any) => pickFields(chk, ['id', 'bucket', 'title', 'detail', 'fixAction']));
    }
    safe.insights = ins;
  }

  safe.headers = [];
  return safe;
}

export function sanitizeInboxRouteForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object' || !raw.id) return null;
  const safe = pickFields(raw, [
    'id',
    'address',
    'forwardToUrl',
    'unreadCount',
    'lastReceived',
    'status',
    'isShieldAlias',
    'shieldLabel',
    'shieldPurpose',
    'shieldExpiresAt',
    'deletedMessageIds',
  ]);

  if (Array.isArray(raw.messages)) {
    safe.messages = raw.messages
      .filter((m: any) => m && typeof m === 'object' && m.id)
      .map((m: any) => {
        const msg = pickFields(m, [
          'id',
          'senderName',
          'from',
          'to',
          'subject',
          'snippet',
          'receivedAt',
          'fullTimestamp',
          'unread',
          'folder',
          'securityScan',
        ]);
        if (m.payloadShredded || String(m.snippet || '').includes('REDACTED BY ZERO-RETENTION')) {
          msg.snippet = m.byodbArchived
            ? 'Body stored in your connected database.'
            : 'Body discarded per retention policy.';
        } else if (typeof msg.snippet === 'string' && msg.snippet.length > 280) {
          msg.snippet = msg.snippet.slice(0, 280);
        }
        return msg;
      });
  }
  return safe;
}

export function sanitizeApiKeyForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object' || !raw.id) return null;
  const safe = pickFields(raw, [
    'id',
    'name',
    'prefix',
    'mode',
    'permission',
    'domainScope',
    'lastUsed',
    'createdAt',
    'totalSent',
    'revoked',
  ]);
  const rawPrefixOrToken = String(raw.prefix || raw.fullToken || '').trim();
  const safeHintPrefix = rawPrefixOrToken.startsWith('zk_') ? 'zk_' : 'nv_';
  safe.prefix = maskSecretHintValue(rawPrefixOrToken, safeHintPrefix);
  if (!safe.mode && rawPrefixOrToken) {
    safe.mode = /_(test)_/i.test(rawPrefixOrToken) ? 'zk_test' : 'zk_live';
  }
  return safe;
}

export function sanitizeWebhookForByodb(raw: any): Record<string, any> | null {
  if (!raw || typeof raw !== 'object' || !raw.id) return null;
  const safe = pickFields(raw, ['id', 'url', 'events', 'status', 'createdAt', 'lastTriggeredAt']);
  if (Array.isArray(safe.events)) {
    safe.events = safe.events.map((ev: any) => String(ev));
  }
  safe.signingSecret = maskSecretHintValue(raw.signingSecret || raw.signing_secret, 'whsec_');
  return safe;
}

function sanitizeGenericList<T extends Record<string, any>>(
  rawList: any,
  allowedFields: readonly string[],
  idField: string = 'id'
): T[] | undefined {
  if (!Array.isArray(rawList)) return undefined;
  return rawList
    .filter((item) => item && typeof item === 'object' && item[idField])
    .map((item) => scrubForbiddenKeysDeep(pickFields(item, allowedFields)) as T);
}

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
export function sanitizeWorkspaceStateForByodb<T extends Record<string, any>>(
  rawState: T,
  options: SanitizeByodbOptions = {}
): Record<string, any> {
  if (!rawState || typeof rawState !== 'object') return {};
  const externalTarget = options.externalTarget !== false;
  const cols = externalTarget && options.storagePolicy ? options.storagePolicy.collections : null;
  const allow = (key: keyof NonNullable<typeof cols>) => (!cols ? true : Boolean(cols[key]));
  const out: Record<string, any> = {};

  if (!externalTarget) {
    for (const [k, v] of Object.entries(rawState)) {
      if (k === 'logs') continue;
      if (FORBIDDEN_RECURSIVE_KEYS.has(k.toLowerCase())) continue;
      if (!ALLOWED_EXTERNAL_TOP_LEVEL_KEYS.has(k)) {
        out[k] = scrubForbiddenKeysDeep(v);
      }
    }
  }

  if (typeof rawState.workspaceId === 'string') out.workspaceId = rawState.workspaceId;
  if (typeof rawState.updatedAt === 'string') out.updatedAt = rawState.updatedAt;
  if (Array.isArray(rawState.deletedIds)) {
    out.deletedIds = Array.from(
      new Set(rawState.deletedIds.map((x: any) => String(x || '').trim()).filter(Boolean))
    );
  }
  if (allow('domains') && Array.isArray(rawState.connectedDomains)) {
    out.connectedDomains = Array.from(
      new Set(
        rawState.connectedDomains
          .map((d: any) => String(d || '').trim().toLowerCase())
          .filter(Boolean)
      )
    );
  }
  if (allow('domains') && Array.isArray(rawState.verifiedDomains)) {
    out.verifiedDomains = Array.from(
      new Set(
        rawState.verifiedDomains
          .map((d: any) => String(d || '').trim().toLowerCase())
          .filter(Boolean)
      )
    );
  }
  if (allow('domains') && Array.isArray(rawState.domainRecords)) {
    out.domainRecords = rawState.domainRecords.map(sanitizeDomainRecordForByodb).filter(Boolean);
  }
  if (allow('inboxes') && Array.isArray(rawState.inboxRoutes)) {
    out.inboxRoutes = rawState.inboxRoutes.map(sanitizeInboxRouteForByodb).filter(Boolean);
  }
  if (allow('emails') && Array.isArray(rawState.emails)) {
    out.emails = rawState.emails.map(sanitizeEmailRecordForByodb).filter(Boolean);
  }
  if (allow('templates') && Array.isArray(rawState.templates)) {
    out.templates = sanitizeGenericList(rawState.templates, [
      'id',
      'name',
      'slug',
      'category',
      'status',
      'subject',
      'updatedAt',
      'html',
    ]);
  }
  if (allow('broadcasts') && Array.isArray(rawState.broadcasts)) {
    out.broadcasts = sanitizeGenericList(rawState.broadcasts, [
      'id',
      'name',
      'audience',
      'status',
      'recipientsCount',
      'sentAt',
      'subject',
      'html',
    ]);
  }
  if (allow('workflows') && Array.isArray(rawState.workflows)) {
    out.workflows = rawState.workflows
      .filter((w: any) => w && typeof w === 'object' && w.id)
      .map((w: any) => {
        const wf = pickFields(w, ['id', 'name', 'triggerEvent', 'status', 'runs24h']);
        wf.steps = Array.isArray(w.steps)
          ? w.steps
              .filter((s: any) => s && typeof s === 'object' && s.id)
              .map((s: any) => pickFields(s, ['id', 'type', 'title', 'subtitle']))
          : [];
        return wf;
      });
  }
  if (allow('contacts') && Array.isArray(rawState.contacts)) {
    out.contacts = sanitizeGenericList(rawState.contacts, [
      'id',
      'email',
      'firstName',
      'lastName',
      'company',
      'subscribed',
      'topics',
      'createdAt',
    ]);
  }
  if (allow('properties') && Array.isArray(rawState.properties)) {
    out.properties = sanitizeGenericList(rawState.properties, [
      'id',
      'key',
      'type',
      'fallbackValue',
    ]);
  }
  // Security boundary: API keys, webhooks, and teamMembers are strictly Nulvey-only
  // and NEVER written to external customer BYODB databases (not even masked).
  if (!externalTarget && Array.isArray(rawState.apiKeys)) {
    out.apiKeys = rawState.apiKeys.map(sanitizeApiKeyForByodb).filter(Boolean);
  }
  if (!externalTarget && Array.isArray(rawState.teamMembers)) {
    out.teamMembers = rawState.teamMembers.map((item: any) => item).filter((item: any) => item && typeof item === 'object' && item.id)
      .map((item: any) => scrubForbiddenKeysDeep(pickFields(item, ['id', 'email', 'role', 'status'])));
  }
  if (allow('suppressions') && Array.isArray(rawState.suppressions)) {
    out.suppressions = sanitizeGenericList(rawState.suppressions, [
      'id',
      'email',
      'reason',
      'addedAt',
    ]);
  }
  if (
    allow('unsubscribeSettings') &&
    rawState.unsubscribeSettings &&
    typeof rawState.unsubscribeSettings === 'object'
  ) {
    out.unsubscribeSettings = pickFields(rawState.unsubscribeSettings, [
      'brandTitle',
      'unsubscribeNote',
    ]);
  }

  const scrubbed = scrubForbiddenKeysDeep(out);
  if (!externalTarget && Array.isArray(rawState.webhooks)) {
    scrubbed.webhooks = rawState.webhooks.map(sanitizeWebhookForByodb).filter(Boolean);
  }
  return scrubbed;
}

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
  headers: Array<{ key: string; value: string }>;
  tags?: Array<{ name: string; value: string }>;
  attachmentsMeta?: ByodbAttachmentMetadataEntry[];
  createdAt: string;
  updatedAt?: string;
}

const MAX_BYODB_HTML_CHARS = 512_000;
const MAX_BYODB_TEXT_CHARS = 256_000;

const SENSITIVE_ARCHIVE_HEADER_NAMES = new Set([
  'authorization',
  'x-api-key',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-ses-internal',
]);

/**
 * Strips client-held `#k=` / `#dek` decryption fragments and unextracted `<secret>`
 * plaintext from email bodies before writing into customer BYODB storage.
 */
export function redactSecretVaultFragmentsFromText(raw: string): string {
  if (typeof raw !== 'string' || !raw) return '';
  let out = raw
    .replace(/(\/(?:v|s)\/[A-Za-z0-9_-]{4,64})#(?:k=)?[A-Za-z0-9_-]{6,}/gi, '$1#CLIENT_KEY_REDACTED')
    .replace(/#k=[A-Za-z0-9_-]{6,}/gi, '#k=CLIENT_KEY_REDACTED')
    .replace(/<secret\b[^>]*>[\s\S]*?<\/secret>/gi, '<secret>[REDACTED_VAULT_SECRET]</secret>');
  if (/<secret\b/i.test(out) && !/<\/secret>/i.test(out)) {
    out = out.replace(/<secret\b[^>]*>[\s\S]*$/i, '<secret>[REDACTED_VAULT_SECRET]</secret>');
  }
  return out;
}

function normalizeEmailArrayForArchive(rawList: unknown): string[] {
  const arr = Array.isArray(rawList)
    ? rawList
    : typeof rawList === 'string' && rawList.trim()
    ? [rawList]
    : [];
  const cleaned: string[] = [];
  for (const item of arr) {
    if (typeof item !== 'string') continue;
    const val = item.trim().slice(0, 320);
    if (val) cleaned.push(val);
    if (cleaned.length >= 50) break;
  }
  return cleaned;
}

function sanitizeHeadersForArchive(rawHeaders: unknown): Array<{ key: string; value: string }> {
  if (!rawHeaders) return [];
  const entries: Array<{ key: string; value: string }> = [];
  if (Array.isArray(rawHeaders)) {
    for (const item of rawHeaders) {
      if (!item || typeof item !== 'object') continue;
      const k = String((item as any).key || (item as any).name || '').trim().slice(0, 128);
      const low = k.toLowerCase();
      if (!k || SENSITIVE_ARCHIVE_HEADER_NAMES.has(low) || low.startsWith('x-zerosend-') || low.startsWith('x-nulvey-')) {
        continue;
      }
      const v = redactSecretVaultFragmentsFromText(String((item as any).value || ''))
        .trim()
        .slice(0, 1024);
      entries.push({ key: k, value: v });
      if (entries.length >= 32) break;
    }
  } else if (typeof rawHeaders === 'object') {
    for (const [rawKey, rawVal] of Object.entries(rawHeaders as Record<string, unknown>)) {
      const k = String(rawKey || '').trim().slice(0, 128);
      const low = k.toLowerCase();
      if (!k || SENSITIVE_ARCHIVE_HEADER_NAMES.has(low) || low.startsWith('x-zerosend-') || low.startsWith('x-nulvey-')) {
        continue;
      }
      const v = redactSecretVaultFragmentsFromText(String(rawVal ?? ''))
        .trim()
        .slice(0, 1024);
      entries.push({ key: k, value: v });
      if (entries.length >= 32) break;
    }
  }
  return entries;
}

/**
 * Normalizes and sanitizes a sent or received email record for customer BYODB storage
 * in `nulvey_email_archive`, scrubbing `#k=` vault decryption fragments and internal headers.
 */
export function sanitizeEmailArchiveRecordForByodb(
  raw: Record<string, any> | null | undefined,
  workspaceIdOverride?: string
): ByodbEmailArchiveRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const emailId = String(raw.emailId || raw.id || '').trim().slice(0, 128);
  const workspaceId = String(workspaceIdOverride || raw.workspaceId || '').trim().slice(0, 128);
  if (!emailId || !workspaceId) return null;

  const direction: 'sending' | 'receiving' =
    raw.direction === 'receiving' ? 'receiving' : 'sending';

  const rawHtml =
    typeof raw.htmlBody === 'string'
      ? raw.htmlBody
      : typeof raw.html === 'string'
      ? raw.html
      : typeof raw.htmlSource === 'string'
      ? raw.htmlSource
      : null;

  const rawText =
    typeof raw.textBody === 'string'
      ? raw.textBody
      : typeof raw.text === 'string'
      ? raw.text
      : typeof raw.plainText === 'string'
      ? raw.plainText
      : null;

  const htmlBody =
    rawHtml !== null && rawHtml.trim().length > 0
      ? redactSecretVaultFragmentsFromText(rawHtml).slice(0, MAX_BYODB_HTML_CHARS)
      : null;

  const textBody =
    rawText !== null && rawText.trim().length > 0
      ? redactSecretVaultFragmentsFromText(rawText).slice(0, MAX_BYODB_TEXT_CHARS)
      : null;

  const from = String(raw.from || '').trim().slice(0, 320);
  const to = normalizeEmailArrayForArchive(raw.to);
  const cc = normalizeEmailArrayForArchive(raw.cc);
  const bcc = normalizeEmailArrayForArchive(raw.bcc);
  const replyTo = normalizeEmailArrayForArchive(raw.replyTo || raw.reply_to);
  const subject = redactSecretVaultFragmentsFromText(String(raw.subject || '(No subject)')).slice(
    0,
    998
  );
  const status = String(raw.status || (direction === 'receiving' ? 'Received' : 'Sent'))
    .trim()
    .slice(0, 64);
  const fallbackDomain = (to[0] || from).split('@')[1] || '';
  const domain = String(raw.domain || fallbackDomain).trim().toLowerCase().slice(0, 255);
  const headers = sanitizeHeadersForArchive(raw.headers);

  const tags = Array.isArray(raw.tags)
    ? raw.tags
        .filter((t: any) => t && typeof t === 'object' && t.name)
        .slice(0, 20)
        .map((t: any) => ({
          name: String(t.name).trim().slice(0, 64),
          value: String(t.value ?? '').trim().slice(0, 128),
        }))
    : undefined;

  const createdAt =
    typeof raw.createdAt === 'string' && raw.createdAt.trim()
      ? raw.createdAt.trim().slice(0, 64)
      : typeof raw.created_at === 'string' && raw.created_at.trim()
      ? raw.created_at.trim().slice(0, 64)
      : new Date().toISOString();

  const updatedAt =
    typeof raw.updatedAt === 'string' && raw.updatedAt.trim()
      ? raw.updatedAt.trim().slice(0, 64)
      : new Date().toISOString();

  const allowedSkipReasons = new Set([
    'storage_disabled',
    'empty_payload',
    'exceeds_engine_cap',
    'too_many_attachments',
  ]);
  const attachmentsMeta: ByodbAttachmentMetadataEntry[] | undefined = Array.isArray(
    raw.attachmentsMeta
  )
    ? raw.attachmentsMeta
        .filter((a: any) => a && typeof a === 'object' && a.filename)
        .slice(0, 20)
        .map((a: any, idx: number) => ({
          id: String(a.id || `att_${idx}`).trim().slice(0, 128),
          filename: String(a.filename || 'attachment.bin').trim().slice(0, 200),
          contentType: String(a.contentType || 'application/octet-stream').trim().slice(0, 128),
          sizeBytes: Math.max(0, Math.trunc(Number(a.sizeBytes || 0))),
          ...(typeof a.sha256 === 'string' && a.sha256.trim()
            ? { sha256: a.sha256.trim().slice(0, 64) }
            : {}),
          archived: Boolean(a.archived),
          ...(typeof a.skippedReason === 'string' && allowedSkipReasons.has(a.skippedReason)
            ? { skippedReason: a.skippedReason as ByodbAttachmentMetadataEntry['skippedReason'] }
            : {}),
        }))
    : undefined;

  return {
    emailId,
    workspaceId,
    direction,
    from,
    to,
    ...(cc.length > 0 ? { cc } : {}),
    ...(bcc.length > 0 ? { bcc } : {}),
    ...(replyTo.length > 0 ? { replyTo } : {}),
    subject,
    status,
    domain,
    htmlBody,
    textBody,
    headers,
    ...(tags && tags.length > 0 ? { tags } : {}),
    ...(attachmentsMeta && attachmentsMeta.length > 0 ? { attachmentsMeta } : {}),
    createdAt,
    updatedAt,
  };
}
