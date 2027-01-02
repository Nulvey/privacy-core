import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  extractAndEncryptSecrets,
  decryptVaultPayloadWithDek,
  decryptVaultPayloadWebCrypto,
  extractVaultDekFromFragment,
  wipeSensitiveBuffers,
  verifyZeroWipeAttestation,
  compileEnclaveVaultBindings,
  computeRecipientBlindIndex,
  sanitizeWorkspaceStateForByodb,
  createDefaultByodbStoragePolicy,
  shouldArchiveEmailByPolicy,
  VAULT_ENVELOPE_VERSION,
} from '../dist/index.mjs';

const pkgDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const vectorsPath = path.join(pkgDir, 'testvectors', 'vault-v2-vectors.json');
const cliPath = path.join(pkgDir, 'bin', 'verify-vault.mjs');

test('Vault test vectors pass identically across Node crypto, browser WebCrypto, and offline CLI', async () => {
  const { vectors } = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
  assert.ok(vectors.length >= 8);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nulvey-vault-vec-'));

  try {
    for (const v of vectors) {
      const dek = extractVaultDekFromFragment(v.url);
      const envFile = path.join(tmpDir, `${v.id}.json`);
      fs.writeFileSync(envFile, JSON.stringify(v.envelope), 'utf8');
      const cliArgs = [cliPath, '--url', v.url, '--file', envFile];
      const cliEnv = { ...process.env };
      if (v.passphrase) {
        cliArgs.push('--passphrase-env', 'TEST_VAULT_PASSPHRASE');
        cliEnv.TEST_VAULT_PASSPHRASE = v.passphrase;
      }

      if (v.expect === 'ok') {
        const nodePlain = decryptVaultPayloadWithDek({
          ciphertext: v.envelope.ciphertext,
          iv: v.envelope.iv,
          authTag: v.envelope.authTag,
          dekBase64Url: dek,
          passphrase: v.passphrase,
          passphraseSalt: v.envelope.passphraseSalt,
          vaultId: v.envelope.vaultId,
          version: v.envelope.version,
        });
        assert.equal(nodePlain, v.plaintext, `Node decrypt failed for ${v.id}`);

        const webPlain = await decryptVaultPayloadWebCrypto({
          ciphertext: v.envelope.ciphertext,
          iv: v.envelope.iv,
          authTag: v.envelope.authTag,
          dekBase64Url: dek,
          passphrase: v.passphrase,
          passphraseSalt: v.envelope.passphraseSalt,
          vaultId: v.envelope.vaultId,
          version: v.envelope.version,
        });
        assert.equal(webPlain, v.plaintext, `WebCrypto decrypt failed for ${v.id}`);

        const cli = spawnSync(process.execPath, cliArgs, { env: cliEnv, encoding: 'utf8' });
        assert.equal(cli.status, 0, `CLI failed for ${v.id}: ${cli.stderr}`);
        assert.equal(cli.stdout, v.plaintext, `CLI plaintext mismatch for ${v.id}`);
      } else {
        assert.throws(
          () =>
            decryptVaultPayloadWithDek({
              ciphertext: v.envelope.ciphertext,
              iv: v.envelope.iv,
              authTag: v.envelope.authTag,
              dekBase64Url: dek,
              passphrase: v.passphrase,
              passphraseSalt: v.envelope.passphraseSalt,
              vaultId: v.envelope.vaultId,
              version: v.envelope.version,
            }),
          `Node decrypt should reject ${v.id}`
        );
        await assert.rejects(
          () =>
            decryptVaultPayloadWebCrypto({
              ciphertext: v.envelope.ciphertext,
              iv: v.envelope.iv,
              authTag: v.envelope.authTag,
              dekBase64Url: dek,
              passphrase: v.passphrase,
              passphraseSalt: v.envelope.passphraseSalt,
              vaultId: v.envelope.vaultId,
              version: v.envelope.version,
            }),
          `WebCrypto decrypt should reject ${v.id}`
        );
        const cli = spawnSync(process.execPath, cliArgs, { env: cliEnv, encoding: 'utf8' });
        assert.equal(cli.status, 1, `CLI should fail closed for ${v.id}`);
        assert.equal(cli.stdout, '', `CLI must not leak partial plaintext on failure for ${v.id}`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('extractAndEncryptSecrets never places DEK in stored record, binds v2 AAD, and escapes tag breakout', () => {
  const compiled = compileEnclaveVaultBindings('Key: {{zk_vault:tok}}', {
    tok: 'abc</secret><script>alert(1)</script>',
  });
  const res = extractAndEncryptSecrets(compiled, 'https://vault.example.com/', 1767096900);
  assert.equal(res.vaultRecords.length, 1);
  assert.equal(res.vaultRecords[0].version, VAULT_ENVELOPE_VERSION);
  const recJson = JSON.stringify(res.vaultRecords[0]);
  assert.equal(recJson.includes(res.clientLinks[0].dekBase64Url), false);
  assert.equal(recJson.includes('#k='), false);
  assert.match(res.clientLinks[0].urlWithFragment, /^https:\/\/vault\.example\.com\/v\/[0-9a-f-]+#k=[A-Za-z0-9_-]+$/);
});

test('wipeSensitiveBuffers zeroes Buffers, emits honest protocol tag, fails closed without key, and verifies HMAC', () => {
  const prev = process.env.ENCLAVE_ATTESTATION_KEY;
  delete process.env.ENCLAVE_ATTESTATION_KEY;
  try {
    const b = Buffer.from('sensitive_plaintext_buffer', 'utf8');
    assert.throws(() => wipeSensitiveBuffers({ b }), /Attestation key required/);
    const key = crypto.randomBytes(24).toString('hex');
    const att = wipeSensitiveBuffers({ b }, key);
    assert.equal(att.enclaveProtocol, 'NULVEY_BUFFER_WIPE_V1');
    assert.equal(att.verifiedZeroFilled, true);
    assert.equal(b.every((byte) => byte === 0), true);
    assert.equal(verifyZeroWipeAttestation(att, key), true);
    assert.equal(verifyZeroWipeAttestation({ ...att, totalBytesZeroed: 999 }, key), false);
    assert.equal(verifyZeroWipeAttestation(att, 'different_valid_key_123456'), false);
  } finally {
    if (prev !== undefined) process.env.ENCLAVE_ATTESTATION_KEY = prev;
  }
});

test('computeRecipientBlindIndex normalizes email and rejects short salts', () => {
  const h1 = computeRecipientBlindIndex('  Alice@Example.COM ', 'tenant_salt_1234');
  const h2 = computeRecipientBlindIndex('alice@example.com', 'tenant_salt_1234');
  const h3 = computeRecipientBlindIndex('alice@example.com', 'other_salt_5678');
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
  assert.match(h1, /^[a-f0-9]{64}$/);
  assert.throws(() => computeRecipientBlindIndex('a@b.com', 'short'), /at least 8/);
});

test('BYODB sanitizer strips API keys, webhooks, signing secrets, #k= fragments, logs, and internal keys', () => {
  const rawState = {
    domains: [
      {
        id: 'dom_1',
        name: 'mail.example.com',
        status: 'verified',
        dkim_private_key: '-----BEGIN PRIVATE KEY-----',
        PK: 'TENANT#t1',
        SK: 'DOMAIN#dom_1',
        region: 'internal-region',
      },
    ],
    apiKeys: [{ id: 'k1', name: 'Prod', token: 'nv_live_secret_token_never_sync' }],
    webhooks: [{ id: 'w1', endpoint: 'https://hook.example.com', signing_secret: 'whsec_never_sync' }],
    logs: [{ id: 'l1', ip: '1.2.3.4' }],
    team: [{ email: 'admin@example.com', role: 'owner' }],
    emails: [
      {
        id: 'em_1',
        from: 'a@mail.example.com',
        to: ['b@example.com'],
        subject: 'Hello',
        html: '<p>body</p>',
        urlWithFragment: 'https://vault.example.com/v/1#k=MUST_STRIP',
      },
    ],
  };
  const clean = sanitizeWorkspaceStateForByodb(rawState);
  const json = JSON.stringify(clean);
  assert.equal(json.includes('nv_live_secret_token_never_sync'), false);
  assert.equal(json.includes('whsec_never_sync'), false);
  assert.equal(json.includes('BEGIN PRIVATE KEY'), false);
  assert.equal(json.includes('MUST_STRIP'), false);
  assert.equal(json.includes('TENANT#t1'), false);
  assert.equal(json.includes('admin@example.com'), false);

  const policy = createDefaultByodbStoragePolicy();
  assert.equal(typeof shouldArchiveEmailByPolicy(policy, { direction: 'receiving', domain: 'example.com' }).allowed, 'boolean');
});

test('extractAndEncryptSecrets wraps HTML #k= links only outside attributes and anchors when wrapLinksInHtml is true', () => {
  const plainRes = extractAndEncryptSecrets('Token: <secret>tok_plain_123</secret>', 'https://vault.example.com', 1767096900);
  const plainUrl = plainRes.clientLinks[0].urlWithFragment;
  assert.equal(plainRes.sanitizedContent, `Token: ${plainUrl}`);

  const htmlRes = extractAndEncryptSecrets(
    '<p>Token: <secret>tok_html_456</secret></p><p>Reset: <a href="<secret>https://reset.example.com/tok</secret>">Click here</a></p><p><a href="https://example.com">Inside: <secret>tok_nested_789</secret></a></p>',
    'https://vault.example.com',
    1767096900,
    { wrapLinksInHtml: true }
  );
  const [url1, url2, url3] = htmlRes.clientLinks.map((l) => l.urlWithFragment);
  assert.ok(htmlRes.sanitizedContent.includes(`<p>Token: <a href="${url1}">${url1}</a></p>`));
  assert.ok(htmlRes.sanitizedContent.includes(`<p>Reset: <a href="${url2}">Click here</a></p>`));
  assert.ok(htmlRes.sanitizedContent.includes(`<a href="https://example.com">Inside: ${url3}</a>`));
  assert.equal(htmlRes.sanitizedContent.includes('<a href="<a'), false);
});
