import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createDefaultLimiter, createSyncApp } from './app.js';

const dbPath = process.env['KEYHAVEN_SYNC_DB'] ?? './keyhaven-sync.db';
const secretHex = process.env['KEYHAVEN_SYNC_SECRET'];
const serverSecret = secretHex ? Buffer.from(secretHex, 'hex') : randomBytes(32);

if (serverSecret.length < 32) {
  console.error('KEYHAVEN_SYNC_SECRET must decode to at least 32 bytes');
  process.exit(1);
}

const db = new DatabaseSync(dbPath);
const app = createSyncApp(db, {
  serverSecret,
  authLimiter: createDefaultLimiter(),
});

const port = Number(process.env['PORT'] ?? '8787');
const MAX_BODY_BYTES = 256 * 1024;

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  try {
    const url = `http://localhost:${port}${req.url ?? '/'}`;
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    for await (const chunk of req) {
      const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      totalBytes += bufChunk.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        req.destroy();
        res.statusCode = 413;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'payload_too_large' }));
        return;
      }
      chunks.push(bufChunk);
    }
    const method = req.method ?? 'GET';
    const hasBody = method !== 'GET' && method !== 'HEAD';
    const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === 'string') headers.set(k, v);
    }
    const request = new Request(url, {
      method,
      headers,
      body: hasBody ? bodyBuf : undefined,
    });
    const response = await app.fetch(request);
    res.statusCode = response.status;
    response.headers.forEach((val, key) => {
      res.setHeader(key, val);
    });
    const buf = Buffer.from(await response.arrayBuffer());
    res.end(buf);
  } catch (err) {
    console.error('sync-server HTTP dispatch error:', err);
    if (!res.headersSent) {
      res.statusCode = 500;
    }
    res.end(JSON.stringify({ error: 'internal_error' }));
  }
}

const server = createServer((req, res) => {
  void handleRequest(req, res);
});

server.listen(port, '127.0.0.1', () => {
  console.error(`Keyhaven sync-server listening on http://127.0.0.1:${port}`);
});
