import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createSyncApp } from '../src/app.js';
import { RateLimiter } from '../src/rate-limit.js';

const tempDirs: string[] = [];

function createTestServer(opts?: { maxAuthAttempts?: number }) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'kh-sync-srv-'));
  tempDirs.push(dir);
  const dbPath = path.join(dir, 'sync.db');
  const db = new DatabaseSync(dbPath);
  const serverSecret = randomBytes(32);
  const app = createSyncApp(db, {
    serverSecret,
    authLimiter: new RateLimiter({ maxAttempts: opts?.maxAuthAttempts ?? 50, windowMs: 60_000 }),
  });

  async function req(method: string, urlPath: string, body?: unknown, headers?: Record<string, string>) {
    const res = await app.request(urlPath, {
      method,
      headers: {
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...headers,
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = (await res.json()) as Record<string, unknown>;
    return { status: res.status, json };
  }

  return { db, dbPath, app, req };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop();
    if (d) rmSync(d, { recursive: true, force: true });
  }
});

describe('Keyhaven zero-knowledge sync server', () => {
  const kdf = {
    alg: 'argon2id13' as const,
    passes: 3,
    memory_kib: 262_144,
    salt: 'EBESExQVFhcYGRobHB0eHw',
  };
  const wrappedVk = { v: 1 as const, n: 'nonce-wvk', c: 'ciphertext-wrapped-vk-opaque' };
  const recoveryVk = { v: 1 as const, n: 'nonce-rvk', c: 'ciphertext-recovery-vk-opaque' };
  const authVerifier = 'auth-verifier-opaque-subkey-secret-value-001';
  const recoveryVerifier = 'recovery-verifier-opaque-secret-value-002';

  it('handles prelogin fake stability, auth rate limits, device approval, and recovery login', async () => {
    const srv = createTestServer({ maxAuthAttempts: 12 });

    // Unknown email returns deterministic fake KDF params.
    const fake1 = await srv.req('POST', '/v1/prelogin', { email: 'Nobody@Example.com' });
    const fake2 = await srv.req('POST', '/v1/prelogin', { email: 'nobody@example.com' });
    expect(fake1.status).toBe(200);
    expect(fake1.json['kdf']).toEqual(fake2.json['kdf']);

    // Register account + Device A.
    const reg = await srv.req('POST', '/v1/accounts', {
      email: 'juel@example.com',
      kdf,
      authVerifier,
      recoveryVerifier,
      vaultId: 'vault-uuid-001',
      wrappedVk,
      recoveryVk,
      deviceName: 'Zenbook',
    });
    expect(reg.status).toBe(201);
    const tokenA = String(reg.json['accessToken']);

    // Known email returns stored KDF.
    const preReal = await srv.req('POST', '/v1/prelogin', { email: 'juel@example.com' });
    expect(preReal.status).toBe(200);
    expect(preReal.json['kdf']).toEqual(kdf);

    // Wrong verifier returns 401.
    const badLogin = await srv.req('POST', '/v1/login', {
      email: 'juel@example.com',
      authVerifier: 'wrong-verifier-value-that-must-fail-check-999',
      deviceId: String(reg.json['deviceId']),
    });
    expect(badLogin.status).toBe(401);

    // Register Device B -> pending until Device A approves with approvalCode.
    const devB = await srv.req('POST', '/v1/devices', {
      email: 'juel@example.com',
      authVerifier,
      deviceName: 'Pixel Fold',
    });
    expect(devB.status).toBe(202);
    const deviceBId = String(devB.json['deviceId']);
    const approvalCode = String(devB.json['approvalCode']);

    const pendingLogin = await srv.req('POST', '/v1/login', {
      email: 'juel@example.com',
      authVerifier,
      deviceId: deviceBId,
    });
    expect(pendingLogin.status).toBe(403);
    expect(pendingLogin.json['error']).toBe('device_not_approved');

    // Wrong approval code fails.
    const wrongApprove = await srv.req(
      'POST',
      `/v1/devices/${deviceBId}/approve`,
      { approvalCode: 'ZZZZ-9999' },
      { authorization: `Bearer ${tokenA}` },
    );
    expect(wrongApprove.status).toBe(403);

    // Valid approval from Device A unlocks Device B.
    const approveOk = await srv.req(
      'POST',
      `/v1/devices/${deviceBId}/approve`,
      { approvalCode },
      { authorization: `Bearer ${tokenA}` },
    );
    expect(approveOk.status).toBe(200);

    const loginB = await srv.req('POST', '/v1/login', {
      email: 'juel@example.com',
      authVerifier,
      deviceId: deviceBId,
    });
    expect(loginB.status).toBe(200);
    expect(typeof loginB.json['accessToken']).toBe('string');

    // Recovery Key sign-in approves Device C directly without an existing device.
    const recLogin = await srv.req('POST', '/v1/login/recovery', {
      email: 'juel@example.com',
      recoveryVerifier,
      deviceName: 'Emergency Laptop',
    });
    expect(recLogin.status).toBe(200);
    expect(typeof recLogin.json['accessToken']).toBe('string');

    // Auth rate limiter kicks in with 429 on bursts from one IP, without locking out another IP for the same email.
    let saw429 = false;
    for (let i = 0; i < 15; i++) {
      const burst = await srv.req(
        'POST',
        '/v1/prelogin',
        { email: 'burst@example.com' },
        { 'x-forwarded-for': '198.51.100.10' },
      );
      if (burst.status === 429) {
        saw429 = true;
        break;
      }
    }
    expect(saw429).toBe(true);
    const otherIp = await srv.req(
      'POST',
      '/v1/prelogin',
      { email: 'burst@example.com' },
      { 'x-forwarded-for': '203.0.113.5' },
    );
    expect(otherIp.status).toBe(200);

    // Duplicate vaultId on account registration returns 409 (never uncaught 500).
    const dupVault = await srv.req('POST', '/v1/accounts', {
      email: 'other-user@example.com',
      kdf,
      authVerifier,
      recoveryVerifier,
      vaultId: String(reg.json['vaultId']),
      wrappedVk,
      recoveryVk,
      deviceName: 'Other Device',
    });
    expect(dupVault.status).toBe(409);

    srv.db.close();
  });

  it('enforces 400 validation, 409 seq/ver rollback checks, two-device convergence, and zero plaintext in DB dump', async () => {
    const srv = createTestServer();
    const reg = await srv.req('POST', '/v1/accounts', {
      email: 'sync@example.com',
      kdf,
      authVerifier,
      recoveryVerifier,
      vaultId: 'vault-uuid-002',
      wrappedVk,
      recoveryVk,
      deviceName: 'Device A',
    });
    const vaultId = String(reg.json['vaultId']);
    const tokenA = String(reg.json['accessToken']);

    const devB = await srv.req('POST', '/v1/devices', {
      email: 'sync@example.com',
      authVerifier,
      deviceName: 'Device B',
    });
    await srv.req(
      'POST',
      `/v1/devices/${String(devB.json['deviceId'])}/approve`,
      { approvalCode: String(devB.json['approvalCode']) },
      { authorization: `Bearer ${tokenA}` },
    );
    const loginB = await srv.req('POST', '/v1/login', {
      email: 'sync@example.com',
      authVerifier,
      deviceId: String(devB.json['deviceId']),
    });
    const tokenB = String(loginB.json['accessToken']);

    // 1. Bad request body returns 400.
    const badPut = await srv.req(
      'PUT',
      `/v1/vaults/${vaultId}/items/item-1`,
      { ver: 0, deleted: 'nope' },
      { authorization: `Bearer ${tokenA}`, 'if-match': '0' },
    );
    expect(badPut.status).toBe(400);

    // 2. Device A creates item-1 at ver 2 -> seq 1.
    const CANARY_PLAINTEXT = 'CANARY-SYNC-SECRET-PASSWORD';
    const blobV2 = {
      ver: 2,
      wrappedKey: { v: 1, n: 'n1', c: 'opaque-wk-1' },
      body: { v: 1, n: 'n2', c: 'opaque-body-ciphertext-1' },
      deleted: false,
    };
    const put1 = await srv.req('PUT', `/v1/vaults/${vaultId}/items/item-1`, blobV2, {
      authorization: `Bearer ${tokenA}`,
      'if-match': '0',
    });
    expect(put1.status).toBe(200);
    expect(put1.json['seq']).toBe(1);

    // 3. Stale If-Match seq from Device B -> 409 conflict with current row.
    const staleSeq = await srv.req(
      'PUT',
      `/v1/vaults/${vaultId}/items/item-1`,
      { ...blobV2, ver: 3 },
      { authorization: `Bearer ${tokenB}`, 'if-match': '0' },
    );
    expect(staleSeq.status).toBe(409);

    // 4. Stale ver (<= current.ver) even with matching If-Match -> 409 rollback refusal.
    const staleVer = await srv.req(
      'PUT',
      `/v1/vaults/${vaultId}/items/item-1`,
      blobV2,
      { authorization: `Bearer ${tokenB}`, 'if-match': '1' },
    );
    expect(staleVer.status).toBe(409);

    // 5. Device B pulls since=0 and receives item-1 at seq=1, then pushes item-2 at ver=1 -> seq=2.
    const pullB = await srv.req('GET', `/v1/vaults/${vaultId}/items?since=0`, undefined, {
      authorization: `Bearer ${tokenB}`,
    });
    expect(pullB.status).toBe(200);
    expect(pullB.json['head']).toBe(1);
    expect((pullB.json['items'] as unknown[]).length).toBe(1);

    const blobItem2 = {
      ver: 1,
      wrappedKey: { v: 1, n: 'n3', c: 'opaque-wk-2' },
      body: { v: 1, n: 'n4', c: 'opaque-body-ciphertext-2' },
      deleted: false,
    };
    const put2 = await srv.req('PUT', `/v1/vaults/${vaultId}/items/item-2`, blobItem2, {
      authorization: `Bearer ${tokenB}`,
      'if-match': '0',
    });
    expect(put2.status).toBe(200);
    expect(put2.json['seq']).toBe(2);

    // Device A pulls since=1 -> gets item-2 -> both devices see identical full history at since=0.
    const pullAInc = await srv.req('GET', `/v1/vaults/${vaultId}/items?since=1`, undefined, {
      authorization: `Bearer ${tokenA}`,
    });
    expect(pullAInc.status).toBe(200);
    expect((pullAInc.json['items'] as Array<{ id: string }>).map((x) => x.id)).toEqual(['item-2']);

    const fullA = await srv.req('GET', `/v1/vaults/${vaultId}/items?since=0`, undefined, {
      authorization: `Bearer ${tokenA}`,
    });
    const fullB = await srv.req('GET', `/v1/vaults/${vaultId}/items?since=0`, undefined, {
      authorization: `Bearer ${tokenB}`,
    });
    expect(fullA.json).toEqual(fullB.json);

    // 6. Empty If-Match returns 400 and oversized body returns 413; RateLimiter evicts expired buckets.
    const emptyIfMatch = await srv.req('PUT', `/v1/vaults/${vaultId}/items/item-3`, blobItem2, {
      authorization: `Bearer ${tokenA}`,
      'if-match': '   ',
    });
    expect(emptyIfMatch.status).toBe(400);

    const oversized = await srv.app.fetch(
      new Request(`http://sync.local/v1/vaults/${vaultId}/items/item-3`, {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${tokenA}`,
          'if-match': '0',
          'content-type': 'application/json',
        },
        body: JSON.stringify({ huge: 'x'.repeat(270_000) }),
      }),
    );
    expect(oversized.status).toBe(413);

    let nowMs = 1_000;
    const limiter = new RateLimiter({ maxAttempts: 2, windowMs: 1_000, now: () => nowMs });
    expect(limiter.checkAndRecord('ip-1')).toBe(true);
    expect(limiter.checkAndRecord('ip-2')).toBe(true);
    expect(limiter.bucketCount).toBe(2);
    nowMs += 2_000;
    expect(limiter.checkAndRecord('ip-3')).toBe(true);
    expect(limiter.bucketCount).toBe(1);

    // 7. DB dump on disk contains zero raw secrets/verifiers/tokens/plaintext.
    srv.db.close();
    const rawDump = readFileSync(srv.dbPath);
    for (const secret of [authVerifier, recoveryVerifier, tokenA, tokenB, CANARY_PLAINTEXT]) {
      expect(rawDump.includes(Buffer.from(secret, 'utf8'))).toBe(false);
    }
  });
});
