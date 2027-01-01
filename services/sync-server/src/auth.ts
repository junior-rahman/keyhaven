import { createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { Hono, type MiddlewareHandler } from 'hono';
import * as z from 'zod/v4';
import type { RateLimiter } from './rate-limit.js';

export interface SyncServerConfig {
  serverSecret: Buffer;
  sessionTtlMs?: number;
  approvalTtlMs?: number;
  authLimiter: RateLimiter;
}

const DEFAULT_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_APPROVAL_TTL_MS = 5 * 60 * 1000;
const PAIRING_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const KdfParamsSchema = z.object({
  alg: z.literal('argon2id13'),
  passes: z.number().int().min(3).max(20),
  memory_kib: z.number().int().min(65_536).max(1_048_576),
  salt: z.string().min(16).max(64),
});

const SealedSchema = z.object({
  v: z.literal(1),
  n: z.string().max(64),
  c: z.string().max(1_500_000),
});

const RegisterAccountSchema = z.object({
  email: z.email(),
  kdf: KdfParamsSchema,
  authVerifier: z.string().min(32).max(256),
  recoveryVerifier: z.string().min(32).max(256),
  vaultId: z.string().min(8).max(128),
  wrappedVk: SealedSchema,
  recoveryVk: SealedSchema,
  deviceName: z.string().min(1).max(100),
});

const PreloginSchema = z.object({
  email: z.email(),
});

const LoginSchema = z.object({
  email: z.email(),
  authVerifier: z.string().min(32).max(256),
  deviceId: z.string().min(8).max(128),
});

const AddDeviceSchema = z.object({
  email: z.email(),
  authVerifier: z.string().min(32).max(256),
  deviceName: z.string().min(1).max(100),
});

const ApproveDeviceSchema = z.object({
  approvalCode: z.string().min(4).max(32),
});

const RecoveryLoginSchema = z.object({
  email: z.email(),
  recoveryVerifier: z.string().min(32).max(256),
  deviceName: z.string().min(1).max(100),
});

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function hashVerifier(verifier: string, saltHex?: string): { saltHex: string; hashHex: string } {
  const salt = saltHex ?? randomBytes(16).toString('hex');
  const derived = scryptSync(verifier, salt, 32);
  return { saltHex: salt, hashHex: derived.toString('hex') };
}

export function verifyVerifier(verifier: string, saltHex: string, expectedHex: string): boolean {
  const derived = scryptSync(verifier, saltHex, 32);
  const expected = Buffer.from(expectedHex, 'hex');
  return derived.length === expected.length && timingSafeEqual(derived, expected);
}

export function fakePreloginParams(serverSecret: Buffer, email: string): z.infer<typeof KdfParamsSchema> {
  const normalized = normalizeEmail(email);
  const mac = createHmac('sha256', serverSecret).update(`kh/v1/fake-prelogin/${normalized}`).digest();
  return {
    alg: 'argon2id13',
    passes: 3,
    memory_kib: 262_144,
    salt: mac.subarray(0, 16).toString('base64url'),
  };
}

function generateApprovalCode(): string {
  const bytes = randomBytes(8);
  let out = '';
  for (let i = 0; i < 8; i++) {
    const b = bytes[i] ?? 0;
    out += PAIRING_ALPHABET[b % PAIRING_ALPHABET.length] ?? 'A';
    if (i === 3) out += '-';
  }
  return out;
}

function normalizeCode(code: string): string {
  return code.trim().toUpperCase().replace(/[\s-]+/g, '');
}

function issueSession(db: DatabaseSync, accountId: string, deviceId: string, ttlMs: number): string {
  const rawToken = randomBytes(32).toString('base64url');
  const tokenHash = sha256Hex(rawToken);
  const now = Date.now();
  db.prepare(
    'INSERT INTO session (token_hash, account_id, device_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
  ).run(tokenHash, accountId, deviceId, now + ttlMs, new Date(now).toISOString());
  return rawToken;
}

export interface SyncEnv {
  Variables: {
    accountId: string;
    deviceId: string;
  };
}

export function createAuthMiddleware(db: DatabaseSync): MiddlewareHandler<SyncEnv> {
  return async (c, next) => {
    const authHeader = c.req.header('Authorization') ?? '';
    if (!authHeader.startsWith('Bearer ')) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    const token = authHeader.slice('Bearer '.length).trim();
    if (token.length < 16) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    const tokenHash = sha256Hex(token);
    const row = db
      .prepare(
        `SELECT s.account_id, s.device_id, s.expires_at, d.status
         FROM session s
         JOIN device d ON d.id = s.device_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as { account_id: string; device_id: string; expires_at: number; status: string } | undefined;

    if (!row || row.expires_at < Date.now() || row.status !== 'approved') {
      return c.json({ error: 'unauthorized' }, 401);
    }
    c.set('accountId', row.account_id);
    c.set('deviceId', row.device_id);
    await next();
  };
}

export function authRoutes(db: DatabaseSync, config: SyncServerConfig): Hono<SyncEnv> {
  if (config.serverSecret.length < 32) {
    throw new Error('Sync serverSecret must be at least 32 bytes');
  }
  const app = new Hono<SyncEnv>();
  const requireDevice = createAuthMiddleware(db);
  const sessionTtl = config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const approvalTtl = config.approvalTtlMs ?? DEFAULT_APPROVAL_TTL_MS;

  const rateKey = (route: string, c: { req: { header: (name: string) => string | undefined } }, email: string): string => {
    const fwd = c.req.header('x-forwarded-for')?.split(',')[0]?.trim();
    const realIp = c.req.header('x-real-ip')?.trim();
    const ip = fwd || realIp || 'local';
    return `${route}:${ip}:${normalizeEmail(email)}`;
  };

  app.post('/v1/accounts', async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = RegisterAccountSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const data = parsed.data;
    const email = normalizeEmail(data.email);
    const existing = db.prepare('SELECT id FROM account WHERE email = ?').get(email) as { id: string } | undefined;
    if (existing) return c.json({ error: 'account_exists' }, 409);
    const existingVault = db.prepare('SELECT id FROM vault WHERE id = ?').get(data.vaultId) as
      | { id: string }
      | undefined;
    if (existingVault) return c.json({ error: 'vault_exists' }, 409);

    const accountId = `acct_${randomUUID()}`;
    const deviceId = `dev_${randomUUID()}`;
    const auth = hashVerifier(data.authVerifier);
    const rec = hashVerifier(data.recoveryVerifier);
    const nowIso = new Date().toISOString();

    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `INSERT INTO account (
           id, email, kdf_json, auth_salt, auth_hash, recovery_salt, recovery_hash,
           vault_id, wrapped_vk, recovery_vk, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        accountId,
        email,
        JSON.stringify(data.kdf),
        auth.saltHex,
        auth.hashHex,
        rec.saltHex,
        rec.hashHex,
        data.vaultId,
        JSON.stringify(data.wrappedVk),
        JSON.stringify(data.recoveryVk),
        nowIso,
      );
      db.prepare(
        `INSERT INTO device (id, account_id, name, status, approval_code_hash, approval_expires_at, created_at)
         VALUES (?, ?, ?, 'approved', NULL, NULL, ?)`,
      ).run(deviceId, accountId, data.deviceName, nowIso);
      db.prepare('INSERT INTO vault (id, account_id, head) VALUES (?, ?, 0)').run(data.vaultId, accountId);
      const accessToken = issueSession(db, accountId, deviceId, sessionTtl);
      db.exec('COMMIT');
      return c.json({ accountId, vaultId: data.vaultId, deviceId, accessToken }, 201);
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  });

  app.post('/v1/prelogin', async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = PreloginSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const email = normalizeEmail(parsed.data.email);
    if (!config.authLimiter.checkAndRecord(rateKey('prelogin', c, email))) {
      return c.json({ error: 'rate_limited' }, 429);
    }

    const row = db.prepare('SELECT kdf_json FROM account WHERE email = ?').get(email) as { kdf_json: string } | undefined;
    if (!row) {
      return c.json({ kdf: fakePreloginParams(config.serverSecret, email) });
    }
    return c.json({ kdf: JSON.parse(row.kdf_json) as unknown });
  });

  app.post('/v1/login', async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = LoginSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const email = normalizeEmail(parsed.data.email);
    if (!config.authLimiter.checkAndRecord(rateKey('login', c, email))) {
      return c.json({ error: 'rate_limited' }, 429);
    }

    const acct = db
      .prepare(
        'SELECT id, kdf_json, auth_salt, auth_hash, vault_id, wrapped_vk, recovery_vk FROM account WHERE email = ?',
      )
      .get(email) as
      | {
          id: string;
          kdf_json: string;
          auth_salt: string;
          auth_hash: string;
          vault_id: string;
          wrapped_vk: string;
          recovery_vk: string;
        }
      | undefined;
    if (!acct || !verifyVerifier(parsed.data.authVerifier, acct.auth_salt, acct.auth_hash)) {
      return c.json({ error: 'unauthorized' }, 401);
    }

    const dev = db
      .prepare('SELECT id, status FROM device WHERE id = ? AND account_id = ?')
      .get(parsed.data.deviceId, acct.id) as { id: string; status: string } | undefined;
    if (!dev) return c.json({ error: 'unauthorized' }, 401);
    if (dev.status !== 'approved') return c.json({ error: 'device_not_approved' }, 403);

    const accessToken = issueSession(db, acct.id, dev.id, sessionTtl);
    return c.json({
      accountId: acct.id,
      vaultId: acct.vault_id,
      deviceId: dev.id,
      accessToken,
      wrappedVk: JSON.parse(acct.wrapped_vk) as unknown,
      recoveryVk: JSON.parse(acct.recovery_vk) as unknown,
      kdf: JSON.parse(acct.kdf_json) as unknown,
    });
  });

  app.post('/v1/devices', async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = AddDeviceSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const email = normalizeEmail(parsed.data.email);
    if (!config.authLimiter.checkAndRecord(rateKey('devices', c, email))) {
      return c.json({ error: 'rate_limited' }, 429);
    }

    const acct = db
      .prepare('SELECT id, auth_salt, auth_hash FROM account WHERE email = ?')
      .get(email) as { id: string; auth_salt: string; auth_hash: string } | undefined;
    if (!acct || !verifyVerifier(parsed.data.authVerifier, acct.auth_salt, acct.auth_hash)) {
      return c.json({ error: 'unauthorized' }, 401);
    }

    const deviceId = `dev_${randomUUID()}`;
    const approvalCode = generateApprovalCode();
    const codeHash = sha256Hex(normalizeCode(approvalCode));
    const expiresAt = Date.now() + approvalTtl;
    db.prepare(
      `INSERT INTO device (id, account_id, name, status, approval_code_hash, approval_expires_at, created_at)
       VALUES (?, ?, ?, 'pending', ?, ?, ?)`,
    ).run(deviceId, acct.id, parsed.data.deviceName, codeHash, expiresAt, new Date().toISOString());

    return c.json({ deviceId, status: 'pending', approvalCode }, 202);
  });

  app.post('/v1/devices/:deviceId/approve', requireDevice, async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = ApproveDeviceSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const { deviceId } = c.req.param();
    const accountId = c.get('accountId');
    const dev = db
      .prepare('SELECT id, status, approval_code_hash, approval_expires_at FROM device WHERE id = ? AND account_id = ?')
      .get(deviceId, accountId) as
      | { id: string; status: string; approval_code_hash: string | null; approval_expires_at: number | null }
      | undefined;
    if (!dev || dev.status !== 'pending' || !dev.approval_code_hash || !dev.approval_expires_at) {
      return c.json({ error: 'not_found' }, 404);
    }
    if (Date.now() > dev.approval_expires_at) {
      return c.json({ error: 'approval_expired' }, 410);
    }
    const candidateHash = Buffer.from(sha256Hex(normalizeCode(parsed.data.approvalCode)), 'hex');
    const expectedHash = Buffer.from(dev.approval_code_hash, 'hex');
    if (candidateHash.length !== expectedHash.length || !timingSafeEqual(candidateHash, expectedHash)) {
      return c.json({ error: 'invalid_approval_code' }, 403);
    }

    db.prepare(
      "UPDATE device SET status = 'approved', approval_code_hash = NULL, approval_expires_at = NULL WHERE id = ?",
    ).run(deviceId);
    return c.json({ deviceId, status: 'approved' });
  });

  app.post('/v1/login/recovery', async (c) => {
    const raw: unknown = await c.req.json().catch(() => null);
    const parsed = RecoveryLoginSchema.safeParse(raw);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);

    const email = normalizeEmail(parsed.data.email);
    if (!config.authLimiter.checkAndRecord(rateKey('recovery', c, email))) {
      return c.json({ error: 'rate_limited' }, 429);
    }

    const acct = db
      .prepare(
        'SELECT id, kdf_json, recovery_salt, recovery_hash, vault_id, wrapped_vk, recovery_vk FROM account WHERE email = ?',
      )
      .get(email) as
      | {
          id: string;
          kdf_json: string;
          recovery_salt: string;
          recovery_hash: string;
          vault_id: string;
          wrapped_vk: string;
          recovery_vk: string;
        }
      | undefined;
    if (!acct || !verifyVerifier(parsed.data.recoveryVerifier, acct.recovery_salt, acct.recovery_hash)) {
      return c.json({ error: 'unauthorized' }, 401);
    }

    const deviceId = `dev_${randomUUID()}`;
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(
        `INSERT INTO device (id, account_id, name, status, approval_code_hash, approval_expires_at, created_at)
         VALUES (?, ?, ?, 'approved', NULL, NULL, ?)`,
      ).run(deviceId, acct.id, parsed.data.deviceName, new Date().toISOString());
      const accessToken = issueSession(db, acct.id, deviceId, sessionTtl);
      db.exec('COMMIT');
      return c.json({
        accountId: acct.id,
        vaultId: acct.vault_id,
        deviceId,
        accessToken,
        wrappedVk: JSON.parse(acct.wrapped_vk) as unknown,
        recoveryVk: JSON.parse(acct.recovery_vk) as unknown,
        kdf: JSON.parse(acct.kdf_json) as unknown,
      });
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  });

  return app;
}
