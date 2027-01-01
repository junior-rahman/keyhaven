import type { DatabaseSync } from 'node:sqlite';
import { Hono } from 'hono';
import * as z from 'zod/v4';
import { createAuthMiddleware, type SyncEnv } from './auth.js';

const Sealed = z.object({ v: z.literal(1), n: z.string().max(64), c: z.string().max(1_500_000) });
const ItemBlob = z.object({
  ver: z.number().int().min(1), // the item's own version, set by the device that edited it
  wrappedKey: Sealed,
  body: Sealed,
  deleted: z.boolean(),
});

interface StoredItemRow {
  id: string;
  seq: number;
  ver: number;
  wrapped_key: string;
  body: string;
  deleted: number;
}

function formatRemoteItem(row: StoredItemRow) {
  return {
    id: row.id,
    seq: row.seq,
    ver: row.ver,
    wrappedKey: JSON.parse(row.wrapped_key) as z.infer<typeof Sealed>,
    body: JSON.parse(row.body) as z.infer<typeof Sealed>,
    deleted: Boolean(row.deleted),
  };
}

function tx<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const out = fn();
    db.exec('COMMIT');
    return out;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export function itemRoutes(db: DatabaseSync): Hono<SyncEnv> {
  const app = new Hono<SyncEnv>();
  const requireDevice = createAuthMiddleware(db);
  app.use('*', requireDevice); // verifies the access token and sets accountId

  app.get('/v1/vaults/:vaultId/items', (c) => {
    const { vaultId } = c.req.param();
    const sinceRaw = c.req.query('since') ?? '0';
    const sinceNum = Number(sinceRaw);
    if (!Number.isInteger(sinceNum) || sinceNum < 0) {
      return c.json({ error: 'bad_request' }, 400);
    }

    const vault = db
      .prepare('SELECT head FROM vault WHERE id = ? AND account_id = ?')
      .get(vaultId, c.get('accountId')) as { head: number } | undefined;
    if (!vault) return c.json({ error: 'not_found' }, 404);

    const rows = db
      .prepare(
        `SELECT id, seq, ver, wrapped_key, body, deleted
         FROM item
         WHERE vault_id = ? AND seq > ?
         ORDER BY seq ASC`,
      )
      .all(vaultId, sinceNum) as unknown as StoredItemRow[];

    return c.json({
      head: vault.head,
      items: rows.map(formatRemoteItem),
    });
  });

  app.put('/v1/vaults/:vaultId/items/:itemId', async (c) => {
    const { vaultId, itemId } = c.req.param();
    const expectedRaw = (c.req.header('If-Match') ?? '0').trim();
    if (!/^\d+$/.test(expectedRaw)) {
      return c.json({ error: 'bad_request' }, 400);
    }
    const expected = Number(expectedRaw);
    if (!Number.isSafeInteger(expected) || expected < 0) {
      return c.json({ error: 'bad_request' }, 400);
    }

    const bodyJson = await c.req.json<unknown>().catch(() => null);
    const parsed = ItemBlob.safeParse(bodyJson);
    if (!parsed.success) return c.json({ error: 'bad_request' }, 400);
    const blob = parsed.data;

    const result = tx(db, () => {
      const vault = db
        .prepare('SELECT head FROM vault WHERE id = ? AND account_id = ?')
        .get(vaultId, c.get('accountId')) as { head: number } | undefined;
      if (!vault) return { status: 404 as const };

      const current = db
        .prepare('SELECT id, seq, ver, wrapped_key, body, deleted FROM item WHERE vault_id = ? AND id = ?')
        .get(vaultId, itemId) as StoredItemRow | undefined;
      if ((current?.seq ?? 0) !== expected) {
        return { status: 409 as const, current: current ? formatRemoteItem(current) : null };
      }
      // A version may only go up. This is a courtesy check: devices do not rely on the server for it.
      if (current && blob.ver <= current.ver) {
        return { status: 409 as const, current: formatRemoteItem(current) };
      }

      const seq = vault.head + 1; // one counter per vault doubles as the changes cursor
      db.prepare('UPDATE vault SET head = ? WHERE id = ?').run(seq, vaultId);
      db.prepare(
        `INSERT INTO item (vault_id, id, seq, ver, wrapped_key, body, deleted) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (vault_id, id) DO UPDATE SET seq = excluded.seq, ver = excluded.ver,
         wrapped_key = excluded.wrapped_key, body = excluded.body, deleted = excluded.deleted`,
      ).run(
        vaultId,
        itemId,
        seq,
        blob.ver,
        JSON.stringify(blob.wrappedKey),
        JSON.stringify(blob.body),
        blob.deleted ? 1 : 0,
      );
      return { status: 200 as const, seq };
    });

    if (result.status === 404) return c.json({ error: 'not_found' }, 404);
    if (result.status === 409) return c.json({ error: 'conflict', current: result.current }, 409);
    return c.json({ seq: result.seq });
  });

  return app;
}
