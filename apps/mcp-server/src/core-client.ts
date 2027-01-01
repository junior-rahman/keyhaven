import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import * as z from 'zod/v4';

export const MAX_FRAME_BYTES = 65_536;
export const DEFAULT_CALL_TIMEOUT_MS = 55_000;

export interface CoreRpc {
  call(method: string, params: unknown): Promise<unknown>;
}

const RpcErrorSchema = z.object({
  code: z.number().optional(),
  message: z.string(),
});

const RpcResponseSchema = z.object({
  jsonrpc: z.literal('2.0'),
  id: z.number().nullable(),
  result: z.unknown().optional(),
  error: RpcErrorSchema.optional(),
});

const HelloStartResultSchema = z.object({
  coreNonce: z.string(),
  coreProof: z.string(),
});

const HelloFinishResultSchema = z.object({
  authenticated: z.boolean(),
});

const proof = (token: Buffer, label: string, clientNonce: Buffer, coreNonce: Buffer): Buffer =>
  createHmac('sha256', token).update(label).update(clientNonce).update(coreNonce).digest();

export function resolveDefaultPipePath(): string {
  const override = process.env['KEYHAVEN_PIPE']?.trim();
  if (override) return override;

  if (process.platform === 'win32') {
    try {
      const csv = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 3000,
      });
      const sidMatch = /"(S-1-[0-9-]+)"/.exec(csv);
      if (sidMatch?.[1]) {
        return `\\\\.\\pipe\\keyhaven-${sidMatch[1]}`;
      }
    } catch {
      // Fallback to username only if whoami fails.
    }
    return `\\\\.\\pipe\\keyhaven-${os.userInfo().username}`;
  }

  const runtimeDir = process.env['XDG_RUNTIME_DIR']?.trim() || '/tmp';
  return path.join(runtimeDir, 'keyhaven.sock');
}

export function resolveDefaultClientsDir(): string {
  if (process.platform === 'win32') {
    return path.join(process.env['LOCALAPPDATA'] ?? os.homedir(), 'Keyhaven', 'clients');
  }
  return path.join(os.homedir(), '.keyhaven', 'clients');
}

interface PendingWaiter {
  resolve: (v: unknown) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class CoreClient implements CoreRpc {
  private nextId = 1;
  private waiting = new Map<number, PendingWaiter>();
  private closed = false;
  private buffer = Buffer.alloc(0);

  private constructor(
    private socket: net.Socket,
    private timeoutMs: number,
  ) {
    socket.on('data', (chunk: Buffer) => {
      this.onData(chunk);
    });
    socket.on('error', (err: Error) => {
      this.failAll(err);
    });
    socket.on('close', () => {
      this.closed = true;
      this.failAll(new Error('Keyhaven is not running. Ask the user to open the Keyhaven app.'));
    });
  }

  get isClosed(): boolean {
    return this.closed;
  }

  close(): void {
    this.closed = true;
    this.socket.destroy();
  }

  private failAll(err: Error): void {
    for (const waiter of this.waiting.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
    this.waiting.clear();
  }

  private onData(chunk: Buffer): void {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const nl = this.buffer.indexOf(0x0a);
      if (nl === -1) {
        if (this.buffer.length > MAX_FRAME_BYTES) {
          this.socket.destroy();
          this.failAll(new Error(`Core response exceeded ${MAX_FRAME_BYTES} byte frame cap.`));
        }
        return;
      }
      if (nl > MAX_FRAME_BYTES) {
        this.socket.destroy();
        this.failAll(new Error(`Core response exceeded ${MAX_FRAME_BYTES} byte frame cap.`));
        return;
      }
      const line = this.buffer.subarray(0, nl).toString('utf8').replace(/\r$/, '');
      this.buffer = this.buffer.subarray(nl + 1);
      if (!line) continue;
      this.handleLine(line);
    }
  }

  private handleLine(line: string): void {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(line);
    } catch {
      this.socket.destroy();
      this.failAll(new Error('Invalid JSON received from Keyhaven core.'));
      return;
    }

    const msg = RpcResponseSchema.safeParse(parsedJson);
    if (!msg.success) {
      this.socket.destroy();
      this.failAll(new Error('Invalid JSON-RPC response shape from Keyhaven core.'));
      return;
    }
    if (msg.data.id === null) return;

    const waiter = this.waiting.get(msg.data.id);
    if (!waiter) return;
    this.waiting.delete(msg.data.id);
    clearTimeout(waiter.timer);

    if (msg.data.error) {
      waiter.reject(new Error(msg.data.error.message));
    } else {
      waiter.resolve(msg.data.result);
    }
  }

  /** One profile per AI client (claude-desktop, claude-code), so each gets its own scopes and its own off switch. */
  static async connect(
    profile: string,
    pipe = resolveDefaultPipePath(),
    clientsDir = resolveDefaultClientsDir(),
    timeoutMs = DEFAULT_CALL_TIMEOUT_MS,
  ): Promise<CoreClient> {
    const tokenFile = path.join(clientsDir, `${profile}.token`);
    const token = Buffer.from((await readFile(tokenFile, 'utf8')).trim(), 'base64url');
    const socket = net.connect(pipe);
    await new Promise<void>((resolve, reject) => {
      socket.once('connect', resolve).once('error', reject);
    });
    const core = new CoreClient(socket, timeoutMs);

    try {
      // Mutual proof: the token never crosses the pipe, and a squatter on the pipe name
      // cannot answer the first challenge, so we stop before sending hello.finish.
      const clientNonce = randomBytes(32);
      const startedRaw = await core.call('hello.start', {
        profile,
        clientNonce: clientNonce.toString('base64url'),
      });
      const started = HelloStartResultSchema.parse(startedRaw);
      const coreNonce = Buffer.from(started.coreNonce, 'base64url');
      const expected = proof(token, 'kh/v1/core', clientNonce, coreNonce);
      const got = Buffer.from(started.coreProof, 'base64url');
      if (got.length !== expected.length || !timingSafeEqual(got, expected)) {
        throw new Error('The program answering on the Keyhaven pipe is not Keyhaven.');
      }

      const finishRaw = await core.call('hello.finish', {
        clientProof: proof(token, 'kh/v1/client', clientNonce, coreNonce).toString('base64url'),
      });
      const finished = HelloFinishResultSchema.parse(finishRaw);
      if (!finished.authenticated) {
        throw new Error('Keyhaven core rejected client authentication.');
      }
      return core;
    } catch (err) {
      core.close();
      throw err;
    }
  }

  call(method: string, params: unknown): Promise<unknown> {
    if (this.closed) {
      return Promise.reject(new Error('Keyhaven is not running. Ask the user to open the Keyhaven app.'));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new Error(`Keyhaven core request timed out after ${this.timeoutMs}ms (${method}).`));
      }, this.timeoutMs);
      this.waiting.set(id, { resolve, reject, timer });
      this.socket.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
}

export class LazyCoreClient implements CoreRpc {
  private client: CoreClient | null = null;
  private connecting: Promise<CoreClient> | null = null;

  constructor(
    private readonly profile: string,
    private readonly pipe = resolveDefaultPipePath(),
    private readonly clientsDir = resolveDefaultClientsDir(),
    private readonly timeoutMs = DEFAULT_CALL_TIMEOUT_MS,
  ) {}

  private async getClient(): Promise<CoreClient> {
    if (this.client && !this.client.isClosed) {
      return this.client;
    }
    if (!this.connecting) {
      this.connecting = CoreClient.connect(this.profile, this.pipe, this.clientsDir, this.timeoutMs)
        .then((c) => {
          this.client = c;
          return c;
        })
        .finally(() => {
          this.connecting = null;
        });
    }
    return this.connecting;
  }

  async call(method: string, params: unknown): Promise<unknown> {
    const c = await this.getClient();
    return c.call(method, params);
  }
}
