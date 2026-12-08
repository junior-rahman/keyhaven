import type { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import { authRoutes, type SyncServerConfig } from './auth.js';
import { itemRoutes } from './items.js';
import { RateLimiter } from './rate-limit.js';
import { initSyncDb } from './schema.js';

export function createSyncApp(db: DatabaseSync, config: SyncServerConfig): Hono {
  if (config.serverSecret.length < 32) {
    throw new Error('Sync serverSecret must be at least 32 bytes');
  }
  initSyncDb(db);

  const app = new Hono();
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
