import type { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { authRoutes, type SyncServerConfig } from './auth.js';
import { itemRoutes } from './items.js';
import { RateLimiter } from './rate-limit.js';
import { initSyncDb } from './schema.js';

const MAX_REQUEST_BODY_BYTES = 256 * 1024;

export function createSyncApp(db: DatabaseSync, config: SyncServerConfig): Hono {
  if (config.serverSecret.length < 32) {
    throw new Error('Sync serverSecret must be at least 32 bytes');
  }
  initSyncDb(db);

  const app = new Hono();
  app.use('*', async (c, next) => {
    const clHeader = c.req.header('content-length');
    if (clHeader !== undefined) {
      const len = Number(clHeader);
      if (!Number.isFinite(len) || len > MAX_REQUEST_BODY_BYTES) {
        return c.json({ error: 'payload_too_large' }, 413);
      }
    }
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD') {
      const rawBuf = await c.req.raw.clone().arrayBuffer();
      if (rawBuf.byteLength > MAX_REQUEST_BODY_BYTES) {
        return c.json({ error: 'payload_too_large' }, 413);
      }
    }
    return next();
  });
  app.onError((err, c) => {
    // Log error type/message only; never log request bodies, headers, or tokens.
    console.error(`sync-server error on ${c.req.method} ${c.req.path}: ${err.message}`);
    return c.json({ error: 'internal_error' }, 500);
  });

  app.get('/health', (c) => c.json({ ok: true }));
  app.route('/', authRoutes(db, config));
  app.route('/', itemRoutes(db));
  return app;
}

export function createDefaultLimiter(): RateLimiter {
  return new RateLimiter({ maxAttempts: 20, windowMs: 60_000 });
}
