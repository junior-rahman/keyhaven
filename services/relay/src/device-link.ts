import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, Server } from 'node:http';
import type { Duplex } from 'node:stream';
import * as z from 'zod/v4';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_WS_FRAME_BYTES = 65_536;

export const TotpBeginResultSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('pending'),
    approvalId: z.string().min(1).max(128),
    itemTitle: z.string().max(80).optional(),
  }),
  z.object({
    status: z.enum(['denied', 'locked', 'not_found', 'rate_limited', 'device_offline']),
  }),
]);

export const TotpCollectResultSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('approved'),
    code: z.string().min(4).max(16),
    secondsLeft: z.number().int().min(0).max(120),
  }),
  z.object({
    status: z.enum(['denied', 'expired', 'locked', 'not_found', 'device_offline']),
  }),
]);

export const CancelResultSchema = z.object({
  status: z.enum(['cancelled', 'not_found', 'device_offline']),
});

export const RelaySearchResultSchema = z.discriminatedUnion('status', [
  z.object({
    status: z.literal('ok'),
    items: z.array(
      z.object({
        id: z.string(),
        title: z.string(),
        site: z.string().nullable().optional(),
        username: z.string().nullable().optional(),
      }),
    ),
  }),
  z.object({
    status: z.enum(['locked', 'device_offline']),
  }),
]);

export interface DeviceLink {
  call(accountId: string, method: string, params: Record<string, unknown>): Promise<unknown>;
}

const RpcResponseSchema = z.object({
  id: z.string(),
  result: z.unknown().optional(),
  error: z.string().optional(),
});

const AuthFrameSchema = z.object({
  type: z.literal('auth'),
  accountId: z.string().min(1).max(128),
  secret: z.string().min(1).max(512),
});

interface PendingRpc {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface DeviceConnection {
  accountId: string;
  socket: Duplex;
  buffer: Buffer;
  pending: Map<string, PendingRpc>;
}

function encodeWsTextFrame(payloadText: string): Buffer {
  const payload = Buffer.from(payloadText, 'utf8');
  if (payload.length > MAX_WS_FRAME_BYTES) {
    throw new Error('Outgoing WebSocket frame exceeds 64 KiB cap');
  }
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function decodeWsFrames(
  buf: Buffer,
): { messages: string[]; close: boolean; remaining: Buffer; error?: string } {
  const messages: string[] = [];
  let offset = 0;
  let close = false;

  while (offset + 2 <= buf.length) {
    const b0 = buf[offset] ?? 0;
    const b1 = buf[offset + 1] ?? 0;
    const opcode = b0 & 0x0f;
    const masked = (b1 & 0x80) !== 0;
    let len = b1 & 0x7f;
    let pos = offset + 2;

    if (len === 126) {
      if (pos + 2 > buf.length) break;
      len = buf.readUInt16BE(pos);
      pos += 2;
    } else if (len === 127) {
      return { messages, close: true, remaining: Buffer.alloc(0), error: 'Frame exceeds 64 KiB cap' };
    }

    if (len > MAX_WS_FRAME_BYTES) {
      return { messages, close: true, remaining: Buffer.alloc(0), error: 'Frame exceeds 64 KiB cap' };
    }

    const maskLen = masked ? 4 : 0;
    if (pos + maskLen + len > buf.length) break;

    let payload = buf.subarray(pos + maskLen, pos + maskLen + len);
    if (masked) {
      const mask = buf.subarray(pos, pos + 4);
      const unmasked = Buffer.alloc(len);
      for (let i = 0; i < len; i++) {
        unmasked[i] = (payload[i] ?? 0) ^ (mask[i % 4] ?? 0);
      }
      payload = unmasked;
    }

    offset = pos + maskLen + len;
    if (opcode === 0x8) {
      close = true;
      break;
    }
    if (opcode === 0x9) {
      // Ignore ping frame contents here; handled safely by dropping or closing cleanly.
      continue;
    }
    if (opcode === 0x1) {
      messages.push(payload.toString('utf8'));
    }
  }

  return { messages, close, remaining: buf.subarray(offset) };
}

/**
 * Derives an account-scoped WebSocket authentication token from the relay's master secret.
 * Binding the secret to `accountId` prevents any connected device from impersonating another account.
 */
export function deriveDeviceLinkToken(masterSecret: string, accountId: string): string {
  return createHmac('sha256', masterSecret).update(`kh/v1/device-link/${accountId}`).digest('base64url');
}

function constantTimeEqual(presentedStr: string, expectedSecret: string): boolean {
  const presented = Buffer.from(presentedStr, 'utf8');
  const expected = Buffer.from(expectedSecret, 'utf8');
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}

function constantTimeTokenMatch(header: string | undefined, expectedSecret: string): boolean {
  if (!header || !header.startsWith('Bearer ')) return false;
  return constantTimeEqual(header.slice('Bearer '.length).trim(), expectedSecret);
}

/**
 * In-memory hub of persistent outbound WebSocket connections initiated by each user's desktop core.
 * Stores zero vault data; offline accounts always resolve to `{ status: 'device_offline' }`.
 */
export class WebSocketDeviceLinkHub implements DeviceLink {
  private readonly connections = new Map<string, DeviceConnection>();

  constructor(private readonly requestTimeoutMs = 55_000) {}

  isConnected(accountId: string): boolean {
    return this.connections.has(accountId);
  }

  async call(accountId: string, method: string, params: Record<string, unknown>): Promise<unknown> {
    const conn = this.connections.get(accountId);
    if (!conn || conn.socket.destroyed) {
      return { status: 'device_offline' };
    }

    const id = randomUUID();
    const frameText = JSON.stringify({ id, method, params });

    return new Promise<unknown>((resolve) => {
      const timer = setTimeout(() => {
        conn.pending.delete(id);
        resolve({ status: 'device_offline' });
      }, this.requestTimeoutMs);

      conn.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: () => {
          clearTimeout(timer);
          resolve({ status: 'device_offline' });
        },
        timer,
      });

      try {
        conn.socket.write(encodeWsTextFrame(frameText));
      } catch {
        conn.pending.delete(id);
        clearTimeout(timer);
        resolve({ status: 'device_offline' });
      }
    });
  }

  attachToServer(server: Server, opts: { deviceLinkSecret: string; path?: string }): void {
    const expectedPath = opts.path ?? '/device-link';
    if (opts.deviceLinkSecret.length < 32) {
      throw new Error('deviceLinkSecret must be at least 32 characters');
    }

    server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
      const reqUrl = req.url ?? '/';
      if (!reqUrl.startsWith(expectedPath)) {
        socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
        socket.destroy();
        return;
      }
      const wsKey = req.headers['sec-websocket-key'];
      if (typeof wsKey !== 'string' || !wsKey) {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
        return;
      }

      let preAuthAccountId: string | null = null;
      if (req.headers['authorization'] !== undefined) {
        const accountHeader = req.headers['x-keyhaven-account'];
        const trimmed = typeof accountHeader === 'string' ? accountHeader.trim() : '';
        if (!trimmed) {
          socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
          socket.destroy();
          return;
        }
        const expectedAccountToken = deriveDeviceLinkToken(opts.deviceLinkSecret, trimmed);
        if (!constantTimeTokenMatch(req.headers['authorization'], expectedAccountToken)) {
          socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
          socket.destroy();
          return;
        }
        preAuthAccountId = trimmed;
      }

      const accept = createHash('sha1').update(`${wsKey}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '\r\n',
        ].join('\r\n'),
      );

      if (preAuthAccountId !== null) {
        this.registerConnection(preAuthAccountId, socket);
      } else {
        this.awaitFirstFrameAuth(socket, opts.deviceLinkSecret);
      }
    });
  }

  private awaitFirstFrameAuth(socket: Duplex, deviceLinkSecret: string): void {
    let buffer: Buffer = Buffer.alloc(0);
    let settled = false;

    const authTimer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
      }
    }, 5_000);

    const onErrorOrClose = () => {
      clearTimeout(authTimer);
      settled = true;
    };

    const onData = (chunk: Buffer) => {
      if (settled) return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_WS_FRAME_BYTES) {
        settled = true;
        clearTimeout(authTimer);
        socket.destroy();
        return;
      }
      const decoded = decodeWsFrames(buffer);
      buffer = decoded.remaining;
      if (decoded.error || decoded.close) {
        settled = true;
        clearTimeout(authTimer);
        socket.destroy();
        return;
      }
      if (decoded.messages.length === 0) return;

      const firstMsg = decoded.messages[0];
      settled = true;
      clearTimeout(authTimer);
      socket.off('data', onData);
      socket.off('close', onErrorOrClose);
      socket.off('error', onErrorOrClose);

      let parsedJson: unknown;
      try {
        parsedJson = firstMsg ? (JSON.parse(firstMsg) as unknown) : null;
      } catch {
        socket.destroy();
        return;
      }

      const parsedAuth = AuthFrameSchema.safeParse(parsedJson);
      const expectedAccountToken = parsedAuth.success
        ? deriveDeviceLinkToken(deviceLinkSecret, parsedAuth.data.accountId)
        : '';
      if (!parsedAuth.success || !constantTimeEqual(parsedAuth.data.secret, expectedAccountToken)) {
        try {
          socket.write(encodeWsTextFrame(JSON.stringify({ type: 'auth_error', error: 'unauthorized' })));
        } catch {
          // ignore write error during disconnect
        }
        socket.destroy();
        return;
      }

      const conn = this.registerConnection(parsedAuth.data.accountId, socket);
      socket.write(encodeWsTextFrame(JSON.stringify({ type: 'auth_ok' })));
      if (decoded.messages.length > 1) {
        this.processIncomingMessages(parsedAuth.data.accountId, conn, decoded.messages.slice(1));
      }
    };

    socket.on('data', onData);
    socket.once('close', onErrorOrClose);
    socket.once('error', onErrorOrClose);
  }

  private registerConnection(accountId: string, socket: Duplex): DeviceConnection {
    const previous = this.connections.get(accountId);
    if (previous) {
      this.cleanupConnection(accountId, previous);
      previous.socket.destroy();
    }

    const conn: DeviceConnection = {
      accountId,
      socket,
      buffer: Buffer.alloc(0),
      pending: new Map(),
    };
    this.connections.set(accountId, conn);

    socket.on('data', (chunk: Buffer) => {
      conn.buffer = Buffer.concat([conn.buffer, chunk]);
      if (conn.buffer.length > MAX_WS_FRAME_BYTES * 2) {
        this.cleanupConnection(accountId, conn);
        socket.destroy();
        return;
      }
      const decoded = decodeWsFrames(conn.buffer);
      conn.buffer = decoded.remaining;
      if (decoded.error) {
        this.cleanupConnection(accountId, conn);
        socket.destroy();
        return;
      }
      this.processIncomingMessages(accountId, conn, decoded.messages);
      if (decoded.close) {
        this.cleanupConnection(accountId, conn);
        socket.end();
      }
    });

    const onDisconnect = () => this.cleanupConnection(accountId, conn);
    socket.on('close', onDisconnect);
    socket.on('error', onDisconnect);
    return conn;
  }

  private processIncomingMessages(_accountId: string, conn: DeviceConnection, messages: string[]): void {
    for (const msg of messages) {
      let rawJson: unknown;
      try {
        rawJson = JSON.parse(msg) as unknown;
      } catch {
        continue;
      }
      const parsed = RpcResponseSchema.safeParse(rawJson);
      if (!parsed.success) continue;
      const wait = conn.pending.get(parsed.data.id);
      if (!wait) continue;
      conn.pending.delete(parsed.data.id);
      if (parsed.data.error) {
        wait.reject(new Error(parsed.data.error));
      } else {
        wait.resolve(parsed.data.result);
      }
    }
  }

  private cleanupConnection(accountId: string, conn: DeviceConnection): void {
    if (this.connections.get(accountId) === conn) {
      this.connections.delete(accountId);
    }
    for (const [id, wait] of conn.pending.entries()) {
      conn.pending.delete(id);
      clearTimeout(wait.timer);
      wait.resolve({ status: 'device_offline' });
    }
  }
}
