#!/usr/bin/env node
/**
 * Offline `#k=` one-time <secret> vault verifier & decryptor for Nulvey envelopes.
 *
 * Zero network calls, zero external dependencies (Node.js `crypto` only).
 * Verifies AES-256-GCM v1/v2 envelopes (including v2 `vault:<vaultId>` AAD binding)
 * and optional PBKDF2-HMAC-SHA256 (100,000 iterations) passphrase wrapping.
 *
 * Usage:
 *   nulvey-verify-vault --url "https://nulvey.nexatools.in/v/<uuid>#k=<dek>" --file envelope.json
 *   cat envelope.json | nulvey-verify-vault --url "https://nulvey.nexatools.in/v/<uuid>#k=<dek>"
 *   # Optional passphrase passed via env var (avoids exposing secret in process argv):
 *   VAULT_PASSPHRASE="..." nulvey-verify-vault --url "<url>" --file envelope.json --passphrase-env VAULT_PASSPHRASE
 */

import crypto from 'node:crypto';
import fs from 'node:fs';

const PBKDF2_ITERATIONS = 100_000;
const MAX_ENVELOPE_BYTES = 1024 * 1024; // 1 MiB ceiling

function parseArgs(argv) {
  const out = { url: '', file: '', passphraseEnv: '', help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--url' && i + 1 < argv.length) out.url = argv[++i];
    else if (a === '--file' && i + 1 < argv.length) out.file = argv[++i];
    else if (a === '--passphrase-env' && i + 1 < argv.length) out.passphraseEnv = argv[++i];
    else throw new Error(`Unknown or incomplete flag: ${a}`);
  }
  return out;
}

function extractDek(rawUrlOrFragment) {
  const str = String(rawUrlOrFragment || '').trim();
  const hashIdx = str.indexOf('#');
  const fragment = hashIdx >= 0 ? str.slice(hashIdx + 1) : str;
  const kMatch = fragment.match(/(?:^|&)k=([A-Za-z0-9_-]+)(?:&|$)/);
  if (kMatch) return kMatch[1];
  if (/^[A-Za-z0-9_-]{43,44}$/.test(fragment)) return fragment;
  throw new Error('Missing or malformed #k=<base64url(dek)> fragment.');
}

function readEnvelopeInput(filePath) {
  if (filePath) {
    const stat = fs.statSync(filePath);
    if (stat.size > MAX_ENVELOPE_BYTES) {
      throw new Error('Envelope file exceeds 1 MiB safety limit.');
    }
    return fs.readFileSync(filePath, 'utf8');
  }
  const chunks = [];
  let total = 0;
  const buf = Buffer.allocUnsafe(65536);
  while (true) {
    let n = 0;
    try {
      n = fs.readSync(0, buf, 0, buf.length, null);
    } catch (err) {
      if (err && err.code === 'EAGAIN') continue;
      throw err;
    }
    if (n === 0) break;
    total += n;
    if (total > MAX_ENVELOPE_BYTES) {
      throw new Error('Envelope stdin exceeds 1 MiB safety limit.');
    }
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(
      'nulvey-verify-vault — offline AES-256-GCM #k= vault verifier (zero network calls)\n\n' +
        'Options:\n' +
        '  --url <url-or-fragment>   Vault link containing #k=<base64url(dek)>\n' +
        '  --file <path>             JSON envelope file (omit to read from stdin)\n' +
        '  --passphrase-env <VAR>    Env var name holding optional vault passphrase\n' +
        '  --help, -h                Show this help text\n'
    );
    process.exit(0);
  }
  if (!args.url) {
    throw new Error('Missing required --url containing #k=<base64url(dek)>.');
  }

  const dekBase64Url = extractDek(args.url);
  const rawJson = readEnvelopeInput(args.file);
  const envObj = JSON.parse(rawJson);
  if (!envObj || typeof envObj !== 'object' || Array.isArray(envObj)) {
    throw new Error('Envelope JSON must be an object.');
  }

  const version = envObj.version === undefined ? 1 : envObj.version;
  if (version !== 1 && version !== 2) {
    throw new Error('Unsupported envelope version: expected 1 or 2.');
  }
  const { ciphertext, iv, authTag, vaultId, passphraseSalt } = envObj;
  if (typeof ciphertext !== 'string' || typeof iv !== 'string' || typeof authTag !== 'string') {
    throw new Error('Envelope must include string fields: ciphertext, iv, authTag.');
  }
  if (version === 2 && (typeof vaultId !== 'string' || vaultId.length === 0)) {
    throw new Error('Version-2 envelope requires non-empty vaultId for AAD verification.');
  }

  const dekBuf = Buffer.from(dekBase64Url, 'base64url');
  const ivBuf = Buffer.from(iv, 'base64url');
  const authTagBuf = Buffer.from(authTag, 'base64url');
  const ctBuf = Buffer.from(ciphertext, 'base64url');
  let derivedKeyBuf = null;
  let plainBuf = null;

  try {
    if (dekBuf.byteLength !== 32) throw new Error('Invalid DEK length: expected 32 bytes.');
    if (ivBuf.byteLength !== 12) throw new Error('Invalid IV length: expected 12 bytes.');
    if (authTagBuf.byteLength !== 16) throw new Error('Invalid authTag length: expected 16 bytes.');

    let keyBuf = dekBuf;
    if (passphraseSalt) {
      if (typeof passphraseSalt !== 'string') throw new Error('Invalid passphraseSalt.');
      if (!args.passphraseEnv) {
        throw new Error('Envelope requires a passphrase; pass --passphrase-env <VAR>.');
      }
      const passphrase = process.env[args.passphraseEnv] || '';
      if (!passphrase) {
        throw new Error(`Environment variable ${args.passphraseEnv} is empty or unset.`);
      }
      const saltBuf = Buffer.from(passphraseSalt, 'base64url');
      derivedKeyBuf = crypto.pbkdf2Sync(
        `${passphrase}:${dekBase64Url}`,
        saltBuf,
        PBKDF2_ITERATIONS,
        32,
        'sha256'
      );
      keyBuf = derivedKeyBuf;
    }

    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, ivBuf, {
      authTagLength: 16,
    });
    decipher.setAuthTag(authTagBuf);
    if (version === 2) {
      decipher.setAAD(Buffer.from(`vault:${vaultId}`, 'utf8'));
    }
    plainBuf = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
    process.stdout.write(plainBuf);
  } finally {
    dekBuf.fill(0);
    if (derivedKeyBuf) derivedKeyBuf.fill(0);
    if (plainBuf) plainBuf.fill(0);
  }
}

try {
  main();
} catch (err) {
  process.stderr.write(
    `[nulvey-verify-vault] FAIL: ${err instanceof Error ? err.message : 'Verification failed'}\n`
  );
  process.exit(1);
}
