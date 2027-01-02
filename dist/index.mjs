// src/zero-knowledge.ts
import crypto from "node:crypto";
var VAULT_ENVELOPE_VERSION = 2;
var LEGACY_VAULT_ENVELOPE_VERSION = 1;
function isInsideHtmlTagOrAnchor(source, offset) {
  const before = source.slice(0, offset);
  const lastLt = before.lastIndexOf("<");
  const lastGt = before.lastIndexOf(">");
  if (lastLt > lastGt) return true;
  const openAnchorMatches = Array.from(before.matchAll(/<a\b[^>]*>/gi));
  const lastOpen = openAnchorMatches[openAnchorMatches.length - 1];
  if (!lastOpen || /\/\s*>$/.test(lastOpen[0])) return false;
  const closeAnchorMatches = Array.from(before.matchAll(/<\/a\s*>/gi));
  const lastClose = closeAnchorMatches[closeAnchorMatches.length - 1];
  return (lastOpen.index ?? -1) > (lastClose?.index ?? -1);
}
function formatVaultUrlAsHtmlLink(urlWithFragment) {
  const safeUrl = urlWithFragment.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return `<a href="${safeUrl}">${safeUrl}</a>`;
}
function getEnclaveAttestationKey(explicitKey) {
  const key = (explicitKey ?? process.env.ENCLAVE_ATTESTATION_KEY ?? "").trim();
  if (key.length < 16) {
    throw new Error(
      "Attestation key required (minimum 16 characters): pass attestationKey explicitly or set ENCLAVE_ATTESTATION_KEY."
    );
  }
  return key;
}
function wipeSensitiveBuffers(buffers, attestationKey) {
  const wipedBuffers = [];
  let totalBytesZeroed = 0;
  let allZero = true;
  for (const [name, buf] of Object.entries(buffers)) {
    if (buf && Buffer.isBuffer(buf)) {
      const byteLength = buf.byteLength;
      buf.fill(0);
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
  const timestamp = (/* @__PURE__ */ new Date()).toISOString();
  const enclaveProtocol = "NULVEY_BUFFER_WIPE_V1";
  const canonicalClaim = `${enclaveProtocol}|${wipedBuffers.join(",")}|${totalBytesZeroed}|${allZero}|${timestamp}`;
  const zeroProofSignature = crypto.createHmac("sha256", getEnclaveAttestationKey(attestationKey)).update(canonicalClaim, "utf8").digest("hex");
  return {
    wipedBuffers,
    totalBytesZeroed,
    timestamp,
    verifiedZeroFilled: allZero,
    enclaveProtocol,
    zeroProofSignature
  };
}
function verifyZeroWipeAttestation(attestation, attestationKey) {
  if (!attestation || !attestation.verifiedZeroFilled) return false;
  const canonicalClaim = `${attestation.enclaveProtocol}|${attestation.wipedBuffers.join(",")}|${attestation.totalBytesZeroed}|${attestation.verifiedZeroFilled}|${attestation.timestamp}`;
  const expectedSig = crypto.createHmac("sha256", getEnclaveAttestationKey(attestationKey)).update(canonicalClaim, "utf8").digest("hex");
  const providedSig = String(attestation.zeroProofSignature || "");
  const a = Buffer.from(expectedSig, "utf8");
  const b = Buffer.from(providedSig, "utf8");
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}
function compileEnclaveVaultBindings(content, vaultBindings) {
  if (!content || !vaultBindings) return content;
  return content.replace(/\{\{zk_vault:([a-zA-Z0-9_-]+)\}\}/g, (fullMatch, slotName) => {
    const binding = vaultBindings[slotName];
    if (!binding) return fullMatch;
    const rawSecret = typeof binding === "string" ? binding : binding.secret;
    const safeSecret = String(rawSecret ?? "").replace(/<(\/?\s*secret\b)/gi, "&lt;$1");
    return `<secret>${safeSecret}</secret>`;
  });
}
function computeRecipientBlindIndex(recipientEmail, tenantSalt) {
  if (!tenantSalt || tenantSalt.length < 8) {
    throw new Error("Zero-Knowledge invariant violation: tenant.salt must be at least 8 characters");
  }
  const normalized = recipientEmail.trim().toLowerCase();
  return crypto.createHmac("sha256", tenantSalt).update(normalized, "utf8").digest("hex");
}
function extractAndEncryptSecrets(inputContent, dashboardDomain, nowEpochSeconds = Math.floor(Date.now() / 1e3), options) {
  const vaultRecords = [];
  const clientLinks = [];
  const cleanDomain = dashboardDomain.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const rawTtl = typeof options?.ttlSeconds === "number" && Number.isFinite(options.ttlSeconds) ? Math.round(options.ttlSeconds) : 900;
  const maxAllowedTtl = typeof options?.maxTtlSeconds === "number" && Number.isFinite(options.maxTtlSeconds) ? Math.max(60, Math.min(604800, Math.round(options.maxTtlSeconds))) : 604800;
  const clampedTtlSeconds = Math.max(60, Math.min(maxAllowedTtl, rawTtl));
  const passphraseAllowed = options?.allowPassphrase !== false;
  const cleanPassphrase = passphraseAllowed && typeof options?.passphrase === "string" && options.passphrase.trim().length > 0 ? options.passphrase.trim() : "";
  const cleanHint = cleanPassphrase && typeof options?.passphraseHint === "string" ? options.passphraseHint.trim().slice(0, 120) : void 0;
  const secretRegex = /<secret>([\s\S]*?)<\/secret>/gi;
  const sanitizedContent = inputContent.replace(
    secretRegex,
    (_fullMatch, rawSecret, offset, fullStr) => {
      const vaultId = crypto.randomUUID();
      const dekBuf = crypto.randomBytes(32);
      const ivBuf = crypto.randomBytes(12);
      const secretPlainBuf = Buffer.from(rawSecret, "utf8");
      let derivedKeyBuf = null;
      let passphraseSaltBase64Url;
      try {
        const dekBase64Url = dekBuf.toString("base64url");
        let effectiveKeyBuf = dekBuf;
        if (cleanPassphrase) {
          const saltBuf = crypto.randomBytes(16);
          passphraseSaltBase64Url = saltBuf.toString("base64url");
          derivedKeyBuf = crypto.pbkdf2Sync(
            `${cleanPassphrase}:${dekBase64Url}`,
            saltBuf,
            1e5,
            32,
            "sha256"
          );
          effectiveKeyBuf = derivedKeyBuf;
        }
        const cipher = crypto.createCipheriv("aes-256-gcm", effectiveKeyBuf, ivBuf);
        cipher.setAAD(Buffer.from(`vault:${vaultId}`, "utf8"));
        const encryptedBuf = Buffer.concat([cipher.update(secretPlainBuf), cipher.final()]);
        const authTagBuf = cipher.getAuthTag();
        const ciphertextBase64Url = encryptedBuf.toString("base64url");
        const ivBase64Url = ivBuf.toString("base64url");
        const authTagBase64Url = authTagBuf.toString("base64url");
        const ttl = nowEpochSeconds + clampedTtlSeconds;
        vaultRecords.push({
          vaultId,
          version: VAULT_ENVELOPE_VERSION,
          ciphertext: ciphertextBase64Url,
          iv: ivBase64Url,
          authTag: authTagBase64Url,
          ttl,
          createdAt: new Date(nowEpochSeconds * 1e3).toISOString(),
          ...cleanPassphrase ? {
            requiresPassphrase: true,
            passphraseSalt: passphraseSaltBase64Url,
            passphraseHint: cleanHint
          } : {}
        });
        const urlWithFragment = `https://${cleanDomain}/v/${vaultId}#k=${dekBase64Url}`;
        clientLinks.push({
          vaultId,
          urlWithFragment,
          dekBase64Url,
          expiresInSeconds: clampedTtlSeconds,
          ...cleanPassphrase ? {
            requiresPassphrase: true,
            passphraseHint: cleanHint
          } : {}
        });
        if (options?.wrapLinksInHtml && !isInsideHtmlTagOrAnchor(fullStr, offset)) {
          return formatVaultUrlAsHtmlLink(urlWithFragment);
        }
        return urlWithFragment;
      } finally {
        secretPlainBuf.fill(0);
        dekBuf.fill(0);
        if (derivedKeyBuf) derivedKeyBuf.fill(0);
      }
    }
  );
  return {
    sanitizedContent,
    vaultRecords,
    clientLinks
  };
}
function decryptVaultPayloadWithDek(params) {
  const dekBuf = Buffer.from(params.dekBase64Url, "base64url");
  const ivBuf = Buffer.from(params.iv, "base64url");
  const authTagBuf = Buffer.from(params.authTag, "base64url");
  const ciphertextBuf = Buffer.from(params.ciphertext, "base64url");
  let derivedKeyBuf = null;
  if (params.version !== void 0 && params.version !== LEGACY_VAULT_ENVELOPE_VERSION && params.version !== VAULT_ENVELOPE_VERSION) {
    throw new Error(`Unsupported vault envelope version: expected 1 or 2.`);
  }
  const envelopeVersion = params.version ?? LEGACY_VAULT_ENVELOPE_VERSION;
  const useAad = envelopeVersion === VAULT_ENVELOPE_VERSION;
  if (useAad && !params.vaultId) {
    throw new Error("Vault ID is required to decrypt an AAD-bound vault envelope.");
  }
  try {
    if (dekBuf.byteLength !== 32) {
      throw new Error("Invalid DEK length: expected 256-bit (32-byte) key");
    }
    if (ivBuf.byteLength !== 12) {
      throw new Error("Invalid GCM IV length: expected 12 bytes");
    }
    if (authTagBuf.byteLength !== 16) {
      throw new Error("Invalid GCM authTag length: expected 16 bytes");
    }
    let keyBuf = dekBuf;
    if (params.passphraseSalt) {
      if (!params.passphrase) {
        throw new Error("Passphrase required to unlock this vault.");
      }
      const saltBuf = Buffer.from(params.passphraseSalt, "base64url");
      derivedKeyBuf = crypto.pbkdf2Sync(
        `${params.passphrase}:${params.dekBase64Url}`,
        saltBuf,
        1e5,
        32,
        "sha256"
      );
      keyBuf = derivedKeyBuf;
    }
    const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuf, ivBuf, {
      authTagLength: 16
    });
    decipher.setAuthTag(authTagBuf);
    if (useAad) {
      decipher.setAAD(Buffer.from(`vault:${params.vaultId}`, "utf8"));
    }
    const decryptedBuf = Buffer.concat([decipher.update(ciphertextBuf), decipher.final()]);
    const plaintext = decryptedBuf.toString("utf8");
    decryptedBuf.fill(0);
    return plaintext;
  } finally {
    dekBuf.fill(0);
    if (derivedKeyBuf) derivedKeyBuf.fill(0);
  }
}
function computeRamInboxScore(params) {
  let score = 100;
  const deductions = [];
  const subject = params.subject || "";
  const html = params.html || "";
  const text = params.text || "";
  const alphaChars = subject.replace(/[^a-zA-Z]/g, "");
  if (alphaChars.length >= 6 && alphaChars === alphaChars.toUpperCase()) {
    score -= 18;
    deductions.push({
      rule: "SUBJECT_ALL_CAPS",
      points: 18,
      detail: "Subject line is all uppercase, triggering spam filter penalties."
    });
  }
  if ((subject.match(/!/g) || []).length >= 2) {
    score -= 10;
    deductions.push({
      rule: "EXCESSIVE_PUNCTUATION",
      points: 10,
      detail: "Multiple exclamation marks in subject reduce inbox placement."
    });
  }
  const spamKeywords = /\b(act now|100% free|guaranteed winner|urgent wire|click below immediately)\b/i;
  if (spamKeywords.test(subject) || spamKeywords.test(html) || spamKeywords.test(text)) {
    score -= 22;
    deductions.push({
      rule: "HIGH_RISK_PHRASE",
      points: 22,
      detail: "Contains high-risk promotional or phishing trigger phrasing."
    });
  }
  if (html.trim().length > 0 && text.trim().length === 0) {
    score -= 8;
    deductions.push({
      rule: "MISSING_TEXT_ALT",
      points: 8,
      detail: "HTML payload provided without a multipart text/plain alternative."
    });
  }
  const unguardedSecretPattern = /\b(sk_live_[a-zA-Z0-9]{10,}|ghp_[a-zA-Z0-9]{15,}|AKIA[0-9A-Z]{16})\b/;
  if (unguardedSecretPattern.test(html) || unguardedSecretPattern.test(text)) {
    score -= 25;
    deductions.push({
      rule: "UNGUARDED_CREDENTIAL_IN_BODY",
      points: 25,
      detail: "Detected raw API key outside <secret> tags. Wrap sensitive credentials in <secret>...</secret>."
    });
  }
  const clampedScore = Math.max(0, Math.min(100, score));
  let verdict = "EXCELLENT";
  if (clampedScore < 55) verdict = "HIGH_SPAM_RISK";
  else if (clampedScore < 75) verdict = "WARNING";
  else if (clampedScore < 90) verdict = "GOOD";
  return {
    score: clampedScore,
    verdict,
    deductions
  };
}

// src/vault-webcrypto.ts
var VAULT_PBKDF2_ITERATIONS = 1e5;
var VAULT_ENVELOPE_VERSION2 = 2;
var LEGACY_VAULT_ENVELOPE_VERSION2 = 1;
function base64UrlToUint8Array(b64url) {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - padded.length % 4) % 4;
  const b64 = padded + "=".repeat(padLen);
  if (typeof atob === "function") {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return new Uint8Array(Buffer.from(b64, "base64"));
}
function extractVaultDekFromFragment(rawFragmentOrUrl) {
  const raw = String(rawFragmentOrUrl || "").trim();
  if (!raw) return "";
  const hashIdx = raw.indexOf("#");
  const fragment = (hashIdx >= 0 ? raw.slice(hashIdx + 1) : raw).trim();
  if (!fragment) return "";
  if (fragment.startsWith("k=")) {
    return fragment.slice(2).split("&")[0].trim();
  }
  return fragment.split("&")[0].trim();
}
async function decryptVaultPayloadWebCrypto(params) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this environment.");
  }
  if (params.version !== void 0 && params.version !== LEGACY_VAULT_ENVELOPE_VERSION2 && params.version !== VAULT_ENVELOPE_VERSION2) {
    throw new Error("Unsupported vault envelope version: expected 1 or 2.");
  }
  const envelopeVersion = params.version ?? LEGACY_VAULT_ENVELOPE_VERSION2;
  const useAad = envelopeVersion === VAULT_ENVELOPE_VERSION2;
  if (useAad && !params.vaultId) {
    throw new Error("Vault ID is required to decrypt an AAD-bound vault envelope.");
  }
  const ivBytes = base64UrlToUint8Array(params.iv);
  const cipherBytes = base64UrlToUint8Array(params.ciphertext);
  const tagBytes = base64UrlToUint8Array(params.authTag);
  if (ivBytes.byteLength !== 12) {
    throw new Error("Invalid GCM IV length: expected 12 bytes.");
  }
  if (tagBytes.byteLength !== 16) {
    throw new Error("Invalid GCM authTag length: expected 16 bytes.");
  }
  const combined = new Uint8Array(cipherBytes.length + tagBytes.length);
  combined.set(cipherBytes, 0);
  combined.set(tagBytes, cipherBytes.length);
  let aesKey;
  if (params.passphraseSalt) {
    const cleanPass = String(params.passphrase || "");
    if (!cleanPass) {
      throw new Error("PASSPHRASE_REQUIRED");
    }
    const saltBytes = base64UrlToUint8Array(params.passphraseSalt);
    if (saltBytes.byteLength < 16) {
      throw new Error("Invalid vault passphrase salt length: expected at least 16 bytes.");
    }
    const keyMaterialBytes = new TextEncoder().encode(
      `${cleanPass}:${params.dekBase64Url.trim()}`
    );
    try {
      const baseKey = await subtle.importKey("raw", keyMaterialBytes, "PBKDF2", false, [
        "deriveKey"
      ]);
      aesKey = await subtle.deriveKey(
        {
          name: "PBKDF2",
          salt: saltBytes,
          iterations: VAULT_PBKDF2_ITERATIONS,
          hash: "SHA-256"
        },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      );
    } finally {
      keyMaterialBytes.fill(0);
    }
  } else {
    const dekBytes = base64UrlToUint8Array(params.dekBase64Url.trim());
    try {
      if (dekBytes.byteLength !== 32) {
        throw new Error("Invalid #dek fragment: expected 256-bit key.");
      }
      aesKey = await subtle.importKey(
        "raw",
        dekBytes,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );
    } finally {
      dekBytes.fill(0);
    }
  }
  const decryptOptions = {
    name: "AES-GCM",
    iv: ivBytes,
    tagLength: 128
  };
  if (useAad) {
    decryptOptions.additionalData = new TextEncoder().encode(`vault:${params.vaultId}`);
  }
  const plainBuffer = await subtle.decrypt(
    decryptOptions,
    aesKey,
    combined
  );
  const plainBytes = new Uint8Array(plainBuffer);
  try {
    return new TextDecoder().decode(plainBytes);
  } finally {
    plainBytes.fill(0);
  }
}

// src/byodb-sanitizer.ts
var FORBIDDEN_RECURSIVE_KEYS = /* @__PURE__ */ new Set([
  "pk",
  "sk",
  "salt",
  "key_hash",
  "hash",
  "fulltoken",
  "full_token",
  "tokensecret",
  "urlwithfragment",
  "url_with_fragment",
  "signingsecret",
  "signing_secret",
  "dkim_private_key",
  "dkim_private_key_encrypted",
  "signing_hosted_zone",
  "cloudflare_token",
  "cloudflaretoken",
  "bind_secret",
  "bindsecret",
  "api_token",
  "apitoken",
  "key_secret",
  "keysecret",
  "credentials_encrypted",
  "passwordhash",
  "password_hash",
  "mfasecret",
  "mfa_secret",
  "sessiontoken",
  "session_token",
  "postgresurl",
  "postgres_url",
  "mongouri",
  "mongo_uri",
  "supabasekey",
  "supabase_key",
  "awsaccesskeyid",
  "aws_access_key_id",
  "awssecretaccesskey",
  "aws_secret_access_key",
  "httpauthtoken",
  "http_auth_token",
  "byoses",
  "byoses_active",
  "sesmessageid",
  "ses_message_id",
  "htmlpreview",
  "htmlsource",
  "plaintext",
  "bodyhtml",
  "requestbody",
  "responsebody",
  "ipaddress",
  "useragent",
  "externalid",
  "external_id",
  "rolearn",
  "role_arn",
  "awsrolearn",
  "aws_role_arn",
  "awsexternalid",
  "aws_external_id",
  "apikey",
  "api_key",
  "access_token",
  "accesstoken",
  "refresh_token",
  "refreshtoken",
  "private_key",
  "privatekey",
  "client_secret",
  "clientsecret",
  "authorization",
  "cookie"
]);
var ALLOWED_EXTERNAL_TOP_LEVEL_KEYS = /* @__PURE__ */ new Set([
  "workspaceId",
  "updatedAt",
  "deletedIds",
  "domainRecords",
  "connectedDomains",
  "verifiedDomains",
  "inboxRoutes",
  "emails",
  "templates",
  "broadcasts",
  "workflows",
  "contacts",
  "properties",
  "suppressions",
  "unsubscribeSettings"
]);
function pickFields(obj, allowedKeys) {
  if (!obj || typeof obj !== "object") return {};
  const out = {};
  for (const key of allowedKeys) {
    if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== void 0) {
      out[key] = obj[key];
    }
  }
  return out;
}
function scrubForbiddenKeysDeep(value, depth = 0) {
  if (depth > 8 || value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubForbiddenKeysDeep(item, depth + 1));
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_RECURSIVE_KEYS.has(k.toLowerCase())) continue;
    out[k] = scrubForbiddenKeysDeep(v, depth + 1);
  }
  return out;
}
function maskSecretHintValue(raw, defaultPrefix = "****") {
  const clean = String(raw || "").trim();
  if (!clean) return `${defaultPrefix}\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022`;
  if (clean.includes("\u2022\u2022\u2022\u2022")) return clean.slice(0, 32);
  if (clean.length <= 10) return `${defaultPrefix}\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022`;
  return `${clean.slice(0, 10)}\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022`;
}
function sanitizeDnsRecordForByodb(raw) {
  if (!raw || typeof raw !== "object") return null;
  return pickFields(raw, [
    "id",
    "category",
    "type",
    "name",
    "relativeName",
    "value",
    "ttl",
    "priority",
    "status"
  ]);
}
function sanitizeDomainRecordForByodb(raw) {
  if (!raw || typeof raw !== "object") return null;
  const domainName = String(raw.domain_name || "").trim().toLowerCase();
  if (!domainName) return null;
  const safe = pickFields(raw, [
    "domain_id",
    "domain_name",
    "status",
    "dkim_status",
    "spf_status",
    "dmarc_status",
    "mx_status",
    "dkim_selector",
    "dkim_tokens",
    "dkim_public_key",
    "spf_value",
    "dmarc_value",
    "click_tracking",
    "open_tracking",
    "tls_mode",
    "privacy_retention_mode",
    "created_at",
    "verified_at",
    "last_checked_at"
  ]);
  if (Array.isArray(raw.dns_records)) {
    safe.dns_records = raw.dns_records.map(sanitizeDnsRecordForByodb).filter(Boolean);
  }
  return safe;
}
function sanitizeEmailRecordForByodb(raw) {
  if (!raw || typeof raw !== "object" || !raw.id) return null;
  const safe = pickFields(raw, [
    "id",
    "direction",
    "from",
    "to",
    "subject",
    "domain",
    "status",
    "bounceType",
    "bounceCode",
    "bounceReason",
    "bouncedAt",
    "isBounceDsn",
    "dsnFailedRecipients",
    "dsnLinkedOutboundId",
    "createdAt",
    "relativeTime",
    "apiKeyName"
  ]);
  if (Array.isArray(raw.secrets)) {
    safe.secrets = raw.secrets.filter((s) => s && typeof s === "object").map(
      (s) => pickFields(s, [
        "vaultId",
        "label",
        "status",
        "expiresIn",
        "openedAt",
        "requiresPassphrase",
        "passphraseHint"
      ])
    );
  } else {
    safe.secrets = [];
  }
  if (Array.isArray(raw.events)) {
    safe.events = raw.events.filter((ev) => ev && typeof ev === "object").slice(-25).map((ev) => {
      const picked = pickFields(ev, ["id", "label", "detail", "timestamp"]);
      if (typeof picked.detail === "string") {
        picked.detail = redactSecretVaultFragmentsFromText(picked.detail);
      }
      return picked;
    });
  } else {
    safe.events = [];
  }
  if (raw.insights && typeof raw.insights === "object") {
    const ins = pickFields(raw.insights, [
      "score",
      "htmlBytes",
      "needsAttentionCount",
      "possibleImprovementsCount",
      "doingGreatCount"
    ]);
    if (Array.isArray(raw.insights.checks)) {
      ins.checks = raw.insights.checks.filter((chk) => chk && typeof chk === "object").slice(0, 24).map((chk) => pickFields(chk, ["id", "bucket", "title", "detail", "fixAction"]));
    }
    safe.insights = ins;
  }
  safe.headers = [];
  return safe;
}
function sanitizeInboxRouteForByodb(raw) {
  if (!raw || typeof raw !== "object" || !raw.id) return null;
  const safe = pickFields(raw, [
    "id",
    "address",
    "forwardToUrl",
    "unreadCount",
    "lastReceived",
    "status",
    "isShieldAlias",
    "shieldLabel",
    "shieldPurpose",
    "shieldExpiresAt",
    "deletedMessageIds"
  ]);
  if (Array.isArray(raw.messages)) {
    safe.messages = raw.messages.filter((m) => m && typeof m === "object" && m.id).map((m) => {
      const msg = pickFields(m, [
        "id",
        "senderName",
        "from",
        "to",
        "subject",
        "snippet",
        "receivedAt",
        "fullTimestamp",
        "unread",
        "folder",
        "securityScan"
      ]);
      if (m.payloadShredded || String(m.snippet || "").includes("REDACTED BY ZERO-RETENTION")) {
        msg.snippet = m.byodbArchived ? "Body stored in your connected database." : "Body discarded per retention policy.";
      } else if (typeof msg.snippet === "string" && msg.snippet.length > 280) {
        msg.snippet = msg.snippet.slice(0, 280);
      }
      return msg;
    });
  }
  return safe;
}
function sanitizeApiKeyForByodb(raw) {
  if (!raw || typeof raw !== "object" || !raw.id) return null;
  const safe = pickFields(raw, [
    "id",
    "name",
    "prefix",
    "mode",
    "permission",
    "domainScope",
    "lastUsed",
    "createdAt",
    "totalSent",
    "revoked"
  ]);
  const rawPrefixOrToken = String(raw.prefix || raw.fullToken || "").trim();
  const safeHintPrefix = rawPrefixOrToken.startsWith("zk_") ? "zk_" : "nv_";
  safe.prefix = maskSecretHintValue(rawPrefixOrToken, safeHintPrefix);
  if (!safe.mode && rawPrefixOrToken) {
    safe.mode = /_(test)_/i.test(rawPrefixOrToken) ? "zk_test" : "zk_live";
  }
  return safe;
}
function sanitizeWebhookForByodb(raw) {
  if (!raw || typeof raw !== "object" || !raw.id) return null;
  const safe = pickFields(raw, ["id", "url", "events", "status", "createdAt", "lastTriggeredAt"]);
  if (Array.isArray(safe.events)) {
    safe.events = safe.events.map((ev) => String(ev));
  }
  safe.signingSecret = maskSecretHintValue(raw.signingSecret || raw.signing_secret, "whsec_");
  return safe;
}
function sanitizeGenericList(rawList, allowedFields, idField = "id") {
  if (!Array.isArray(rawList)) return void 0;
  return rawList.filter((item) => item && typeof item === "object" && item[idField]).map((item) => scrubForbiddenKeysDeep(pickFields(item, allowedFields)));
}
function sanitizeWorkspaceStateForByodb(rawState, options = {}) {
  if (!rawState || typeof rawState !== "object") return {};
  const externalTarget = options.externalTarget !== false;
  const cols = externalTarget && options.storagePolicy ? options.storagePolicy.collections : null;
  const allow = (key) => !cols ? true : Boolean(cols[key]);
  const out = {};
  if (!externalTarget) {
    for (const [k, v] of Object.entries(rawState)) {
      if (k === "logs") continue;
      if (FORBIDDEN_RECURSIVE_KEYS.has(k.toLowerCase())) continue;
      if (!ALLOWED_EXTERNAL_TOP_LEVEL_KEYS.has(k)) {
        out[k] = scrubForbiddenKeysDeep(v);
      }
    }
  }
  if (typeof rawState.workspaceId === "string") out.workspaceId = rawState.workspaceId;
  if (typeof rawState.updatedAt === "string") out.updatedAt = rawState.updatedAt;
  if (Array.isArray(rawState.deletedIds)) {
    out.deletedIds = Array.from(
      new Set(rawState.deletedIds.map((x) => String(x || "").trim()).filter(Boolean))
    );
  }
  if (allow("domains") && Array.isArray(rawState.connectedDomains)) {
    out.connectedDomains = Array.from(
      new Set(
        rawState.connectedDomains.map((d) => String(d || "").trim().toLowerCase()).filter(Boolean)
      )
    );
  }
  if (allow("domains") && Array.isArray(rawState.verifiedDomains)) {
    out.verifiedDomains = Array.from(
      new Set(
        rawState.verifiedDomains.map((d) => String(d || "").trim().toLowerCase()).filter(Boolean)
      )
    );
  }
  if (allow("domains") && Array.isArray(rawState.domainRecords)) {
    out.domainRecords = rawState.domainRecords.map(sanitizeDomainRecordForByodb).filter(Boolean);
  }
  if (allow("inboxes") && Array.isArray(rawState.inboxRoutes)) {
    out.inboxRoutes = rawState.inboxRoutes.map(sanitizeInboxRouteForByodb).filter(Boolean);
  }
  if (allow("emails") && Array.isArray(rawState.emails)) {
    out.emails = rawState.emails.map(sanitizeEmailRecordForByodb).filter(Boolean);
  }
  if (allow("templates") && Array.isArray(rawState.templates)) {
    out.templates = sanitizeGenericList(rawState.templates, [
      "id",
      "name",
      "slug",
      "category",
      "status",
      "subject",
      "updatedAt",
      "html"
    ]);
  }
  if (allow("broadcasts") && Array.isArray(rawState.broadcasts)) {
    out.broadcasts = sanitizeGenericList(rawState.broadcasts, [
      "id",
      "name",
      "audience",
      "status",
      "recipientsCount",
      "sentAt",
      "subject",
      "html"
    ]);
  }
  if (allow("workflows") && Array.isArray(rawState.workflows)) {
    out.workflows = rawState.workflows.filter((w) => w && typeof w === "object" && w.id).map((w) => {
      const wf = pickFields(w, ["id", "name", "triggerEvent", "status", "runs24h"]);
      wf.steps = Array.isArray(w.steps) ? w.steps.filter((s) => s && typeof s === "object" && s.id).map((s) => pickFields(s, ["id", "type", "title", "subtitle"])) : [];
      return wf;
    });
  }
  if (allow("contacts") && Array.isArray(rawState.contacts)) {
    out.contacts = sanitizeGenericList(rawState.contacts, [
      "id",
      "email",
      "firstName",
      "lastName",
      "company",
      "subscribed",
      "topics",
      "createdAt"
    ]);
  }
  if (allow("properties") && Array.isArray(rawState.properties)) {
    out.properties = sanitizeGenericList(rawState.properties, [
      "id",
      "key",
      "type",
      "fallbackValue"
    ]);
  }
  if (!externalTarget && Array.isArray(rawState.apiKeys)) {
    out.apiKeys = rawState.apiKeys.map(sanitizeApiKeyForByodb).filter(Boolean);
  }
  if (!externalTarget && Array.isArray(rawState.teamMembers)) {
    out.teamMembers = rawState.teamMembers.map((item) => item).filter((item) => item && typeof item === "object" && item.id).map((item) => scrubForbiddenKeysDeep(pickFields(item, ["id", "email", "role", "status"])));
  }
  if (allow("suppressions") && Array.isArray(rawState.suppressions)) {
    out.suppressions = sanitizeGenericList(rawState.suppressions, [
      "id",
      "email",
      "reason",
      "addedAt"
    ]);
  }
  if (allow("unsubscribeSettings") && rawState.unsubscribeSettings && typeof rawState.unsubscribeSettings === "object") {
    out.unsubscribeSettings = pickFields(rawState.unsubscribeSettings, [
      "brandTitle",
      "unsubscribeNote"
    ]);
  }
  const scrubbed = scrubForbiddenKeysDeep(out);
  if (!externalTarget && Array.isArray(rawState.webhooks)) {
    scrubbed.webhooks = rawState.webhooks.map(sanitizeWebhookForByodb).filter(Boolean);
  }
  return scrubbed;
}
var MAX_BYODB_HTML_CHARS = 512e3;
var MAX_BYODB_TEXT_CHARS = 256e3;
var SENSITIVE_ARCHIVE_HEADER_NAMES = /* @__PURE__ */ new Set([
  "authorization",
  "x-api-key",
  "cookie",
  "set-cookie",
  "proxy-authorization",
  "x-ses-internal"
]);
function redactSecretVaultFragmentsFromText(raw) {
  if (typeof raw !== "string" || !raw) return "";
  let out = raw.replace(/(\/(?:v|s)\/[A-Za-z0-9_-]{4,64})#(?:k=)?[A-Za-z0-9_-]{6,}/gi, "$1#CLIENT_KEY_REDACTED").replace(/#k=[A-Za-z0-9_-]{6,}/gi, "#k=CLIENT_KEY_REDACTED").replace(/<secret\b[^>]*>[\s\S]*?<\/secret>/gi, "<secret>[REDACTED_VAULT_SECRET]</secret>");
  if (/<secret\b/i.test(out) && !/<\/secret>/i.test(out)) {
    out = out.replace(/<secret\b[^>]*>[\s\S]*$/i, "<secret>[REDACTED_VAULT_SECRET]</secret>");
  }
  return out;
}
function normalizeEmailArrayForArchive(rawList) {
  const arr = Array.isArray(rawList) ? rawList : typeof rawList === "string" && rawList.trim() ? [rawList] : [];
  const cleaned = [];
  for (const item of arr) {
    if (typeof item !== "string") continue;
    const val = item.trim().slice(0, 320);
    if (val) cleaned.push(val);
    if (cleaned.length >= 50) break;
  }
  return cleaned;
}
function sanitizeHeadersForArchive(rawHeaders) {
  if (!rawHeaders) return [];
  const entries = [];
  if (Array.isArray(rawHeaders)) {
    for (const item of rawHeaders) {
      if (!item || typeof item !== "object") continue;
      const k = String(item.key || item.name || "").trim().slice(0, 128);
      const low = k.toLowerCase();
      if (!k || SENSITIVE_ARCHIVE_HEADER_NAMES.has(low) || low.startsWith("x-zerosend-") || low.startsWith("x-nulvey-")) {
        continue;
      }
      const v = redactSecretVaultFragmentsFromText(String(item.value || "")).trim().slice(0, 1024);
      entries.push({ key: k, value: v });
      if (entries.length >= 32) break;
    }
  } else if (typeof rawHeaders === "object") {
    for (const [rawKey, rawVal] of Object.entries(rawHeaders)) {
      const k = String(rawKey || "").trim().slice(0, 128);
      const low = k.toLowerCase();
      if (!k || SENSITIVE_ARCHIVE_HEADER_NAMES.has(low) || low.startsWith("x-zerosend-") || low.startsWith("x-nulvey-")) {
        continue;
      }
      const v = redactSecretVaultFragmentsFromText(String(rawVal ?? "")).trim().slice(0, 1024);
      entries.push({ key: k, value: v });
      if (entries.length >= 32) break;
    }
  }
  return entries;
}
function sanitizeEmailArchiveRecordForByodb(raw, workspaceIdOverride) {
  if (!raw || typeof raw !== "object") return null;
  const emailId = String(raw.emailId || raw.id || "").trim().slice(0, 128);
  const workspaceId = String(workspaceIdOverride || raw.workspaceId || "").trim().slice(0, 128);
  if (!emailId || !workspaceId) return null;
  const direction = raw.direction === "receiving" ? "receiving" : "sending";
  const rawHtml = typeof raw.htmlBody === "string" ? raw.htmlBody : typeof raw.html === "string" ? raw.html : typeof raw.htmlSource === "string" ? raw.htmlSource : null;
  const rawText = typeof raw.textBody === "string" ? raw.textBody : typeof raw.text === "string" ? raw.text : typeof raw.plainText === "string" ? raw.plainText : null;
  const htmlBody = rawHtml !== null && rawHtml.trim().length > 0 ? redactSecretVaultFragmentsFromText(rawHtml).slice(0, MAX_BYODB_HTML_CHARS) : null;
  const textBody = rawText !== null && rawText.trim().length > 0 ? redactSecretVaultFragmentsFromText(rawText).slice(0, MAX_BYODB_TEXT_CHARS) : null;
  const from = String(raw.from || "").trim().slice(0, 320);
  const to = normalizeEmailArrayForArchive(raw.to);
  const cc = normalizeEmailArrayForArchive(raw.cc);
  const bcc = normalizeEmailArrayForArchive(raw.bcc);
  const replyTo = normalizeEmailArrayForArchive(raw.replyTo || raw.reply_to);
  const subject = redactSecretVaultFragmentsFromText(String(raw.subject || "(No subject)")).slice(
    0,
    998
  );
  const status = String(raw.status || (direction === "receiving" ? "Received" : "Sent")).trim().slice(0, 64);
  const fallbackDomain = (to[0] || from).split("@")[1] || "";
  const domain = String(raw.domain || fallbackDomain).trim().toLowerCase().slice(0, 255);
  const headers = sanitizeHeadersForArchive(raw.headers);
  const tags = Array.isArray(raw.tags) ? raw.tags.filter((t) => t && typeof t === "object" && t.name).slice(0, 20).map((t) => ({
    name: String(t.name).trim().slice(0, 64),
    value: String(t.value ?? "").trim().slice(0, 128)
  })) : void 0;
  const createdAt = typeof raw.createdAt === "string" && raw.createdAt.trim() ? raw.createdAt.trim().slice(0, 64) : typeof raw.created_at === "string" && raw.created_at.trim() ? raw.created_at.trim().slice(0, 64) : (/* @__PURE__ */ new Date()).toISOString();
  const updatedAt = typeof raw.updatedAt === "string" && raw.updatedAt.trim() ? raw.updatedAt.trim().slice(0, 64) : (/* @__PURE__ */ new Date()).toISOString();
  const allowedSkipReasons = /* @__PURE__ */ new Set([
    "storage_disabled",
    "empty_payload",
    "exceeds_engine_cap",
    "too_many_attachments"
  ]);
  const attachmentsMeta = Array.isArray(
    raw.attachmentsMeta
  ) ? raw.attachmentsMeta.filter((a) => a && typeof a === "object" && a.filename).slice(0, 20).map((a, idx) => ({
    id: String(a.id || `att_${idx}`).trim().slice(0, 128),
    filename: String(a.filename || "attachment.bin").trim().slice(0, 200),
    contentType: String(a.contentType || "application/octet-stream").trim().slice(0, 128),
    sizeBytes: Math.max(0, Math.trunc(Number(a.sizeBytes || 0))),
    ...typeof a.sha256 === "string" && a.sha256.trim() ? { sha256: a.sha256.trim().slice(0, 64) } : {},
    archived: Boolean(a.archived),
    ...typeof a.skippedReason === "string" && allowedSkipReasons.has(a.skippedReason) ? { skippedReason: a.skippedReason } : {}
  })) : void 0;
  return {
    emailId,
    workspaceId,
    direction,
    from,
    to,
    ...cc.length > 0 ? { cc } : {},
    ...bcc.length > 0 ? { bcc } : {},
    ...replyTo.length > 0 ? { replyTo } : {},
    subject,
    status,
    domain,
    htmlBody,
    textBody,
    headers,
    ...tags && tags.length > 0 ? { tags } : {},
    ...attachmentsMeta && attachmentsMeta.length > 0 ? { attachmentsMeta } : {},
    createdAt,
    updatedAt
  };
}

// src/byodb-storage-policy.ts
var BYODB_PLATFORM_ONLY_LOCKED_ITEMS = [
  {
    key: "apiKeys",
    label: "API keys and hashes",
    reason: "Kept solely in Nulvey encrypted key store; never mirrored to external DBs."
  },
  {
    key: "webhooks",
    label: "Webhooks and signing secrets",
    reason: "Webhook endpoints and HMAC secrets remain strictly on Nulvey."
  },
  {
    key: "teamMembers",
    label: "Team members and roles",
    reason: "Access control stays inside Nulvey to prevent unauthorized tampering."
  },
  {
    key: "vaultSecrets",
    label: "One-time secret links (#k= and <secret>)",
    reason: "Client keys and secret plaintext are stripped before any archive write."
  },
  {
    key: "authCredentials",
    label: "Passwords, MFA seeds, and sessions",
    reason: "Authentication material never leaves Nulvey."
  },
  {
    key: "httpLogs",
    label: "Raw HTTP logs, IPs, and billing state",
    reason: "Internal diagnostics and platform infrastructure remain Nulvey-only."
  }
];
var BYODB_COLLECTION_META = [
  {
    key: "emails",
    label: "Email delivery metadata",
    description: "Status, timestamps, recipients, and bounce diagnostics.",
    topLevelKeys: ["emails"]
  },
  {
    key: "inboxes",
    label: "Inbox routes",
    description: "Inbound mailbox addresses, folders, and read state.",
    topLevelKeys: ["inboxRoutes"]
  },
  {
    key: "contacts",
    label: "Audience contacts",
    description: "Subscriber addresses, names, topics, and opt-in state.",
    topLevelKeys: ["contacts"]
  },
  {
    key: "suppressions",
    label: "Suppression list",
    description: "Blocked, bounced, and unsubscribed addresses.",
    topLevelKeys: ["suppressions"]
  },
  {
    key: "templates",
    label: "Email templates",
    description: "Reusable template HTML, subjects, and categories.",
    topLevelKeys: ["templates"]
  },
  {
    key: "broadcasts",
    label: "Broadcasts",
    description: "Campaign metadata, subjects, and recipient counts.",
    topLevelKeys: ["broadcasts"]
  },
  {
    key: "workflows",
    label: "Automations",
    description: "Workflow triggers, step outlines, and run status.",
    topLevelKeys: ["workflows"]
  },
  {
    key: "domains",
    label: "Domains and DNS status",
    description: "Verified hostnames and public DNS records (no private keys).",
    topLevelKeys: ["domainRecords", "connectedDomains", "verifiedDomains"]
  },
  {
    key: "properties",
    label: "Custom properties",
    description: "Contact attribute schemas and fallback values.",
    topLevelKeys: ["properties"]
  },
  {
    key: "unsubscribeSettings",
    label: "Unsubscribe branding",
    description: "Brand title and preference note copy.",
    topLevelKeys: ["unsubscribeSettings"]
  }
];
var BYODB_COLLECTION_PRESETS = {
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
    unsubscribeSettings: false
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
    unsubscribeSettings: false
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
    unsubscribeSettings: true
  }
};
var BYODB_PRESET_LABELS = {
  emails_only: {
    title: "Emails only",
    subtitle: "Store only email delivery metadata and inbox routes."
  },
  emails_and_contacts: {
    title: "Emails & contacts",
    subtitle: "Recommended default: emails, inboxes, contacts, suppressions, and templates."
  },
  full_workspace: {
    title: "Full workspace",
    subtitle: "Store all non-sensitive collections. API keys, webhooks, and team stay on Nulvey."
  }
};
var BYODB_RETENTION_OPTIONS = [
  { value: null, label: "Keep forever" },
  { value: 7, label: "7 days" },
  { value: 30, label: "30 days" },
  { value: 90, label: "90 days" },
  { value: 180, label: "180 days" },
  { value: 365, label: "1 year" }
];
function createDefaultByodbStoragePolicy(archiveEnabled = true) {
  return {
    preset: "emails_and_contacts",
    collections: { ...BYODB_COLLECTION_PRESETS.emails_and_contacts },
    archive: {
      enabled: archiveEnabled,
      directions: "both",
      contentMode: "full",
      includeHeaders: true,
      includeTags: true,
      includeAttachments: true,
      maxBodyKb: 512,
      redactEmailsInHeaders: false,
      domainFilterMode: "all",
      domains: []
    },
    retention: {
      archiveDays: null,
      autoCleanupEnabled: false
    }
  };
}
function detectByodbPreset(collections) {
  const keys = Object.keys(BYODB_COLLECTION_PRESETS.emails_and_contacts);
  for (const preset of ["emails_only", "emails_and_contacts", "full_workspace"]) {
    const target = BYODB_COLLECTION_PRESETS[preset];
    if (keys.every((k) => Boolean(collections[k]) === Boolean(target[k]))) {
      return preset;
    }
  }
  return "custom";
}
function applyByodbPreset(preset, current) {
  const base = normalizeByodbStoragePolicy(current);
  return {
    ...base,
    preset,
    collections: { ...BYODB_COLLECTION_PRESETS[preset] }
  };
}
function normalizeByodbDomainList(raw) {
  const list = Array.isArray(raw) ? raw : typeof raw === "string" ? raw.split(/[\s,;]+/) : [];
  const out = /* @__PURE__ */ new Set();
  for (const entry of list) {
    const dom = String(entry || "").trim().toLowerCase().replace(/^@+/, "").replace(/[^a-z0-9.-]/g, "");
    if (dom && dom.includes(".") && dom.length <= 128) {
      out.add(dom);
      if (out.size >= 50) break;
    }
  }
  return Array.from(out).sort();
}
function normalizeByodbStoragePolicy(raw, fallbackArchiveEnabled) {
  const defaults = createDefaultByodbStoragePolicy(fallbackArchiveEnabled !== false);
  if (!raw || typeof raw !== "object") return defaults;
  const rawCols = raw.collections && typeof raw.collections === "object" ? raw.collections : {};
  const collections = {
    emails: rawCols.emails !== void 0 ? Boolean(rawCols.emails) : defaults.collections.emails,
    inboxes: rawCols.inboxes !== void 0 ? Boolean(rawCols.inboxes) : defaults.collections.inboxes,
    contacts: rawCols.contacts !== void 0 ? Boolean(rawCols.contacts) : defaults.collections.contacts,
    suppressions: rawCols.suppressions !== void 0 ? Boolean(rawCols.suppressions) : defaults.collections.suppressions,
    templates: rawCols.templates !== void 0 ? Boolean(rawCols.templates) : defaults.collections.templates,
    broadcasts: rawCols.broadcasts !== void 0 ? Boolean(rawCols.broadcasts) : defaults.collections.broadcasts,
    workflows: rawCols.workflows !== void 0 ? Boolean(rawCols.workflows) : defaults.collections.workflows,
    domains: rawCols.domains !== void 0 ? Boolean(rawCols.domains) : defaults.collections.domains,
    properties: rawCols.properties !== void 0 ? Boolean(rawCols.properties) : defaults.collections.properties,
    unsubscribeSettings: rawCols.unsubscribeSettings !== void 0 ? Boolean(rawCols.unsubscribeSettings) : defaults.collections.unsubscribeSettings
  };
  const rawArch = raw.archive && typeof raw.archive === "object" ? raw.archive : {};
  const directions = rawArch.directions === "sending" || rawArch.directions === "receiving" ? rawArch.directions : "both";
  const contentMode = rawArch.contentMode === "text_only" || rawArch.contentMode === "metadata_only" ? rawArch.contentMode : "full";
  const domainFilterMode = rawArch.domainFilterMode === "allowlist" || rawArch.domainFilterMode === "blocklist" ? rawArch.domainFilterMode : "all";
  const rawMaxKb = Number(rawArch.maxBodyKb ?? defaults.archive.maxBodyKb);
  const maxBodyKb = Number.isFinite(rawMaxKb) ? Math.max(16, Math.min(512, Math.floor(rawMaxKb))) : 512;
  const archive = {
    enabled: rawArch.enabled !== void 0 ? Boolean(rawArch.enabled) : fallbackArchiveEnabled !== void 0 ? fallbackArchiveEnabled !== false : defaults.archive.enabled,
    directions,
    contentMode,
    includeHeaders: rawArch.includeHeaders !== void 0 ? Boolean(rawArch.includeHeaders) : defaults.archive.includeHeaders,
    includeTags: rawArch.includeTags !== void 0 ? Boolean(rawArch.includeTags) : defaults.archive.includeTags,
    includeAttachments: rawArch.includeAttachments !== void 0 ? Boolean(rawArch.includeAttachments) : defaults.archive.includeAttachments,
    maxBodyKb,
    redactEmailsInHeaders: Boolean(rawArch.redactEmailsInHeaders),
    domainFilterMode,
    domains: normalizeByodbDomainList(rawArch.domains)
  };
  const rawRet = raw.retention && typeof raw.retention === "object" ? raw.retention : {};
  let archiveDays = null;
  if (rawRet.archiveDays !== null && rawRet.archiveDays !== void 0) {
    const n = Number(rawRet.archiveDays);
    if (Number.isFinite(n) && n >= 1) {
      archiveDays = Math.min(3650, Math.floor(n));
    }
  }
  const retention = {
    archiveDays,
    autoCleanupEnabled: archiveDays !== null ? Boolean(rawRet.autoCleanupEnabled) : false,
    ...typeof rawRet.lastCleanupAt === "string" && rawRet.lastCleanupAt ? { lastCleanupAt: rawRet.lastCleanupAt } : {},
    ...typeof rawRet.lastCleanupDeletedCount === "number" && Number.isFinite(rawRet.lastCleanupDeletedCount) ? { lastCleanupDeletedCount: Math.max(0, Math.floor(rawRet.lastCleanupDeletedCount)) } : {}
  };
  return {
    preset: detectByodbPreset(collections),
    collections,
    archive,
    retention
  };
}
function shouldArchiveEmailByPolicy(policy, meta) {
  if (!policy.archive.enabled) {
    return { allowed: false, reason: "archive_disabled" };
  }
  const dir = meta.direction || "sending";
  if (policy.archive.directions === "sending" && dir !== "sending") {
    return { allowed: false, reason: "direction_filtered" };
  }
  if (policy.archive.directions === "receiving" && dir !== "receiving") {
    return { allowed: false, reason: "direction_filtered" };
  }
  const dom = String(meta.domain || "").trim().toLowerCase();
  if (policy.archive.domainFilterMode === "allowlist") {
    if (policy.archive.domains.length === 0 || !dom || !policy.archive.domains.includes(dom)) {
      return { allowed: false, reason: "domain_not_allowlisted" };
    }
  } else if (policy.archive.domainFilterMode === "blocklist") {
    if (dom && policy.archive.domains.includes(dom)) {
      return { allowed: false, reason: "domain_blocklisted" };
    }
  }
  return { allowed: true };
}
function redactEmailsInString(raw) {
  return String(raw || "").replace(
    /([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g,
    "$1***@$2"
  );
}
function shapeArchiveRecordByPolicy(policy, record) {
  const maxChars = Math.max(16384, Math.min(524288, policy.archive.maxBodyKb * 1024));
  let htmlBody = record.htmlBody;
  let textBody = record.textBody;
  if (policy.archive.contentMode === "metadata_only") {
    htmlBody = null;
    textBody = null;
  } else if (policy.archive.contentMode === "text_only") {
    htmlBody = null;
    textBody = typeof textBody === "string" ? textBody.slice(0, maxChars) : null;
  } else {
    htmlBody = typeof htmlBody === "string" ? htmlBody.slice(0, maxChars) : null;
    textBody = typeof textBody === "string" ? textBody.slice(0, maxChars) : null;
  }
  let headers = policy.archive.includeHeaders && Array.isArray(record.headers) ? record.headers : [];
  if (policy.archive.redactEmailsInHeaders && headers.length > 0) {
    headers = headers.map((h) => ({
      key: h.key,
      value: redactEmailsInString(h.value)
    }));
  }
  const tags = policy.archive.includeTags && Array.isArray(record.tags) ? record.tags : [];
  return {
    ...record,
    htmlBody,
    textBody,
    headers,
    tags
  };
}
function buildSampleByodbPayloadPreview(policy) {
  const workspaceCollections = [];
  for (const meta of BYODB_COLLECTION_META) {
    if (policy.collections[meta.key]) {
      workspaceCollections.push(...meta.topLevelKeys);
    }
  }
  const emailArchiveRow = policy.archive.enabled ? {
    email_id: "inb_0194b8f1a9c2",
    direction: policy.archive.directions === "sending" ? "sending" : "receiving",
    from_addr: "sender@example.com",
    to_addrs: ["support@yourdomain.com"],
    subject: "Invoice receipt",
    domain: "yourdomain.com",
    html_body: policy.archive.contentMode === "full" ? "<p>Receipt attached...</p>" : null,
    text_body: policy.archive.contentMode === "metadata_only" ? null : "Receipt attached...",
    headers_json: policy.archive.includeHeaders ? [
      {
        key: "Reply-To",
        value: policy.archive.redactEmailsInHeaders ? "s***@example.com" : "sender@example.com"
      }
    ] : [],
    tags_json: policy.archive.includeTags ? [{ name: "type", value: "receipt" }] : [],
    attachments_stored: policy.archive.includeAttachments,
    secret_fragments: "ALWAYS_REDACTED"
  } : null;
  const retentionSummary = policy.retention.archiveDays === null ? "Keep forever" : policy.retention.autoCleanupEnabled ? `Auto-delete after ${policy.retention.archiveDays} days` : `${policy.retention.archiveDays} days (manual cleanup only)`;
  return {
    workspaceCollections,
    neverStored: BYODB_PLATFORM_ONLY_LOCKED_ITEMS.map((item) => item.key),
    emailArchiveRow,
    retentionSummary
  };
}

// src/byodb-attachment-policy.ts
var MAX_BYODB_ATTACHMENTS_PER_EMAIL = 20;
var BYODB_ATTACHMENT_BYTE_CAPS = {
  dynamodb: 200 * 1024,
  // 200 KB decoded (fits safely under 400 KB item cap after Base64 + AES-GCM envelope)
  firebase: 500 * 1024,
  // 500 KB decoded (fits safely under 1 MiB Firestore document cap)
  mongodb: 10 * 1024 * 1024,
  // 10 MB decoded (fits safely under 16 MiB BSON document cap)
  postgresql: 25 * 1024 * 1024,
  // 25 MB decoded (stored in dedicated nulvey_email_attachments table)
  supabase: 25 * 1024 * 1024,
  // 25 MB decoded (stored in dedicated nulvey_email_attachments table)
  custom_http: 5 * 1024 * 1024,
  // 5 MB decoded (safe HTTPS request payload cap)
  nulvey_disk: 0
  // Never store attachment binaries on Nulvey's own disk or managed DB
};
function resolveByodbAttachmentCapBytes(provider) {
  const key = String(provider || "").trim().toLowerCase();
  if (!key || !Object.prototype.hasOwnProperty.call(BYODB_ATTACHMENT_BYTE_CAPS, key)) {
    return 0;
  }
  return BYODB_ATTACHMENT_BYTE_CAPS[key];
}
function evaluateAttachmentForByodbArchive(params) {
  const capBytes = resolveByodbAttachmentCapBytes(params.provider);
  if (capBytes <= 0) {
    return { allowed: false, capBytes: 0, reason: "storage_disabled" };
  }
  if ((params.index ?? 0) >= MAX_BYODB_ATTACHMENTS_PER_EMAIL) {
    return { allowed: false, capBytes, reason: "too_many_attachments" };
  }
  if (!Number.isFinite(params.sizeBytes) || params.sizeBytes <= 0) {
    return { allowed: false, capBytes, reason: "empty_payload" };
  }
  if (params.sizeBytes > capBytes) {
    return { allowed: false, capBytes, reason: "exceeds_engine_cap" };
  }
  return { allowed: true, capBytes };
}
export {
  BYODB_ATTACHMENT_BYTE_CAPS,
  BYODB_COLLECTION_META,
  BYODB_COLLECTION_PRESETS,
  BYODB_PLATFORM_ONLY_LOCKED_ITEMS,
  BYODB_PRESET_LABELS,
  BYODB_RETENTION_OPTIONS,
  LEGACY_VAULT_ENVELOPE_VERSION,
  MAX_BYODB_ATTACHMENTS_PER_EMAIL,
  VAULT_ENVELOPE_VERSION,
  VAULT_PBKDF2_ITERATIONS,
  applyByodbPreset,
  base64UrlToUint8Array,
  buildSampleByodbPayloadPreview,
  compileEnclaveVaultBindings,
  computeRamInboxScore,
  computeRecipientBlindIndex,
  createDefaultByodbStoragePolicy,
  decryptVaultPayloadWebCrypto,
  decryptVaultPayloadWithDek,
  detectByodbPreset,
  evaluateAttachmentForByodbArchive,
  extractAndEncryptSecrets,
  extractVaultDekFromFragment,
  formatVaultUrlAsHtmlLink,
  isInsideHtmlTagOrAnchor,
  maskSecretHintValue,
  normalizeByodbDomainList,
  normalizeByodbStoragePolicy,
  redactSecretVaultFragmentsFromText,
  resolveByodbAttachmentCapBytes,
  sanitizeApiKeyForByodb,
  sanitizeDomainRecordForByodb,
  sanitizeEmailArchiveRecordForByodb,
  sanitizeEmailRecordForByodb,
  sanitizeInboxRouteForByodb,
  sanitizeWebhookForByodb,
  sanitizeWorkspaceStateForByodb,
  shapeArchiveRecordByPolicy,
  shouldArchiveEmailByPolicy,
  verifyZeroWipeAttestation,
  wipeSensitiveBuffers
};
