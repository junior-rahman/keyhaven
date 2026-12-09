import { randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import {
  CLIENT_CAPABILITIES_META_KEY,
  CLIENT_INFO_META_KEY,
  PROTOCOL_VERSION_META_KEY,
} from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { WebSocketDeviceLinkHub } from '../src/device-link.js';
import { createIntrospectionVerifier } from '../src/oauth.js';
import { NoopPushNotifier, type PushApprovalNotification, type PushNotifier } from '../src/push.js';
import { createRelayHttpHandler } from '../src/relay-server.js';

const ITEM_UUID = '0192f3a0-0000-7000-8000-000000000042';
const MODERN_VERSION = '2026-07-28';

const openServers: Server[] = [];
const openSockets: WebSocket[] = [];

afterEach(async () => {
  while (openSockets.length > 0) {
    const ws = openSockets.pop();
    ws?.close();
  }
  while (openServers.length > 0) {
    const srv = openServers.pop();
    if (srv) {
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }
});

function makeIntrospectionMock(validAccount = 'acct-juel') {
  return createIntrospectionVerifier({
    introspectionUrl: 'https://auth.example.com/oauth/introspect',
    clientId: 'keyhaven-relay',
    clientSecret: 'introspect-secret',
    fetchFn: (_input, init) => {
      const bodyStr = typeof init?.body === 'string' ? init.body : '';
      const token = new URLSearchParams(bodyStr).get('token');
      if (token === 'valid-oauth-token') {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              active: true,
              exp: Math.floor(Date.now() / 1000) + 300,
              sub: validAccount,
              client_id: 'claude-mobile',
              scope: 'keyhaven:totp keyhaven:search',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ active: false }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      );
    },
  });
}

function modernMcpRequest(
  baseUrl: string,
  token: string,
  method: string,
  params: Record<string, unknown>,
  capabilities: Record<string, unknown>,
) {
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': MODERN_VERSION,
    'mcp-method': method,
  };
  if (typeof params.name === 'string') {
    headers['mcp-name'] = params.name;
  }
  return fetch(`${baseUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      jsonrpc: '2.0',
      id: Math.floor(Math.random() * 100_000) + 1,
      method,
      params: {
        ...params,
        _meta: {
          [PROTOCOL_VERSION_META_KEY]: MODERN_VERSION,
          [CLIENT_INFO_META_KEY]: { name: 'claude-ai', version: '1.0.0' },
          [CLIENT_CAPABILITIES_META_KEY]: capabilities,
        },
      },
    }),
  });
}

async function startTestRelay() {
  const stateKey = randomBytes(32);
  const deviceSecret = 'device-link-shared-secret-32-bytes-min-ok';
  const pushed: PushApprovalNotification[] = [];
  const pushNotifier: PushNotifier = {
    notifyApproval(n) {
      pushed.push(n);
      return Promise.resolve();
    },
  };
  const hub = new WebSocketDeviceLinkHub(5_000);
  const handler = createRelayHttpHandler({
    stateKey,
    deviceLink: hub,
    pushNotifier,
    oauthVerifier: makeIntrospectionMock('acct-juel'),
    issuerUrl: new URL('https://auth.example.com'),
    resourceUrl: new URL('http://127.0.0.1/mcp'),
    requiredScopes: ['keyhaven:totp', 'keyhaven:search'],
  });

  const nodeHandler = toNodeHandler({ fetch: handler });
  const server = createServer((req, res) => {
    void nodeHandler(req, res);
  });
  hub.attachToServer(server, { deviceLinkSecret: deviceSecret, path: '/device-link' });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  openServers.push(server);

  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind test server');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsUrl = `ws://127.0.0.1:${addr.port}/device-link`;

  return { baseUrl, wsUrl, deviceSecret, pushed, hub };
}

async function connectDesktopSimulator(
  wsUrl: string,
  deviceSecret: string,
  accountId: string,
  onCall: (method: string, params: Record<string, unknown>) => unknown,
): Promise<WebSocket> {
  const ws = new WebSocket(wsUrl);

  await new Promise<void>((resolve, reject) => {
    const onError = () => reject(new Error('WebSocket failed to open'));
    ws.addEventListener('error', onError, { once: true });
    ws.addEventListener(
      'open',
      () => {
        ws.send(JSON.stringify({ type: 'auth', accountId, secret: deviceSecret }));
      },
      { once: true },
    );
    ws.addEventListener(
      'message',
      (ev) => {
        const ack = JSON.parse(String(ev.data)) as { type?: string };
        if (ack.type === 'auth_ok') {
          ws.removeEventListener('error', onError);
          resolve();
        } else {
          reject(new Error(`Unexpected WebSocket auth response: ${String(ev.data)}`));
        }
      },
      { once: true },
    );
  });

  ws.addEventListener('message', (ev) => {
    const req = JSON.parse(String(ev.data)) as { id: string; method: string; params: Record<string, unknown> };
    const result = onCall(req.method, req.params);
    ws.send(JSON.stringify({ id: req.id, result }));
  });

  openSockets.push(ws);
  return ws;
}

describe('Keyhaven remote MCP relay', () => {
  it('rejects short/empty RELAY_STATE_KEY values', () => {
    expect(() =>
      createRelayHttpHandler({
        stateKey: new Uint8Array(0),
        deviceLink: new WebSocketDeviceLinkHub(),
        pushNotifier: new NoopPushNotifier(),
        oauthVerifier: makeIntrospectionMock(),
        issuerUrl: new URL('https://auth.example.com'),
        resourceUrl: new URL('http://127.0.0.1/mcp'),
      }),
    ).toThrow(/at least 32 bytes/);
  });

  it('enforces OAuth metadata + bearer auth and refuses clients without elicitation or offline desktop', async () => {
    const relay = await startTestRelay();

    // 1. Protected Resource Metadata endpoint is public per RFC 9728.
    const metaRes = await fetch(`${relay.baseUrl}/.well-known/oauth-protected-resource/mcp`);
    expect(metaRes.status).toBe(200);
    const metaJson = (await metaRes.json()) as { authorization_servers?: string[] };
    expect(metaJson.authorization_servers).toContain('https://auth.example.com');

    // 2. Unauthenticated or invalid bearer tokens receive 401 + WWW-Authenticate.
    const noAuth = await modernMcpRequest(relay.baseUrl, 'bad-token', 'tools/list', {}, { elicitation: {} });
    expect(noAuth.status).toBe(401);
    expect(noAuth.headers.get('www-authenticate')).toContain('Bearer');

    // 3. Client WITHOUT elicitation capability gets clean refusal without touching device or push.
    const noElicit = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      { name: 'get_totp', arguments: { itemId: ITEM_UUID, reason: 'Login check' } },
      {},
    );
    expect(noElicit.status).toBe(200);
    const noElicitJson = (await noElicit.json()) as { result: { content: Array<{ text: string }> } };
    expect(noElicitJson.result.content[0]?.text).toBe('get_totp: this client cannot confirm approvals');
    expect(relay.pushed).toHaveLength(0);

    // 4. Client WITH elicitation while desktop is offline returns device_offline (never stored/faked).
    const offlineTotp = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      { name: 'get_totp', arguments: { itemId: ITEM_UUID, reason: 'Login check' } },
      { elicitation: {} },
    );
    const offlineTotpJson = (await offlineTotp.json()) as { result: { content: Array<{ text: string }> } };
    expect(offlineTotpJson.result.content[0]?.text).toBe('get_totp: device_offline');

    const offlineSearch = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      { name: 'search_items', arguments: { query: 'github' } },
      { elicitation: {} },
    );
    const offlineSearchJson = (await offlineSearch.json()) as {
      result: { structuredContent: { status: string; items: unknown[] } };
    };
    expect(offlineSearchJson.result.structuredContent).toEqual({ status: 'device_offline', items: [] });
  });

  it('completes MRTR approval, deny, cancel, and disconnect over live outbound WebSocket', async () => {
    const relay = await startTestRelay();
    const seenMethods: string[] = [];
    let nextOutcome: 'approved' | 'denied' = 'approved';

    const ws = await connectDesktopSimulator(relay.wsUrl, relay.deviceSecret, 'acct-juel', (method) => {
      seenMethods.push(method);
      if (method === 'totp.begin') {
        return { status: 'pending', approvalId: 'ap-ws-1', itemTitle: 'GitHub' };
      }
      if (method === 'totp.collect') {
        return nextOutcome === 'approved'
          ? { status: 'approved', code: '492 017', secondsLeft: 21 }
          : { status: 'denied' };
      }
      if (method === 'approval.cancel') {
        return { status: 'cancelled' };
      }
      return { status: 'ok', items: [] };
    });

    // 1. Approve flow (Round 1 -> push notification + inputRequired -> Round 2 -> TOTP code).
    const r1 = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      { name: 'get_totp', arguments: { itemId: ITEM_UUID, reason: 'Sign in to GitHub' } },
      { elicitation: {} },
    );
    const r1Json = (await r1.json()) as {
      result: {
        resultType?: string;
        inputRequests?: Record<string, unknown>;
        requestState?: string;
        _meta?: { requestState?: string };
      };
    };
    expect(r1Json.result.resultType).toBe('input_required');
    expect(r1Json.result.inputRequests).toBeDefined();
    const stateToken = r1Json.result.requestState ?? r1Json.result._meta?.requestState;
    expect(typeof stateToken).toBe('string');
    expect(relay.pushed).toHaveLength(1);
    expect(relay.pushed[0]?.itemTitle).toBe('GitHub');

    const r2Approve = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      {
        name: 'get_totp',
        arguments: { itemId: ITEM_UUID, reason: 'Sign in to GitHub' },
        requestState: stateToken,
        inputResponses: { approved: { action: 'accept', content: { continue: true } } },
      },
      { elicitation: {} },
    );
    const r2ApproveJson = (await r2Approve.json()) as { result: { content: Array<{ text: string }> } };
    expect(r2ApproveJson.result.content[0]?.text).toBe('Code 492 017, valid for 21 s');

    // 2. Deny path.
    nextOutcome = 'denied';
    const r2Deny = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      {
        name: 'get_totp',
        arguments: { itemId: ITEM_UUID, reason: 'Sign in to GitHub' },
        requestState: stateToken,
        inputResponses: { approved: { action: 'accept', content: { continue: true } } },
      },
      { elicitation: {} },
    );
    const r2DenyJson = (await r2Deny.json()) as { result: { content: Array<{ text: string }> } };
    expect(r2DenyJson.result.content[0]?.text).toBe('get_totp: denied');

    // 3. Cancel path.
    const r2Cancel = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      {
        name: 'get_totp',
        arguments: { itemId: ITEM_UUID, reason: 'Sign in to GitHub' },
        requestState: stateToken,
        inputResponses: { approved: { action: 'decline' } },
      },
      { elicitation: {} },
    );
    const r2CancelJson = (await r2Cancel.json()) as { result: { content: Array<{ text: string }> } };
    expect(r2CancelJson.result.content[0]?.text).toBe('get_totp: cancelled');
    expect(seenMethods).toContain('approval.cancel');

    // 4. Desktop disconnect -> device_offline on next call.
    ws.close();
    await new Promise((r) => setTimeout(r, 50));
    const afterClose = await modernMcpRequest(
      relay.baseUrl,
      'valid-oauth-token',
      'tools/call',
      {
        name: 'get_totp',
        arguments: { itemId: ITEM_UUID, reason: 'Sign in to GitHub' },
        requestState: stateToken,
        inputResponses: { approved: { action: 'accept', content: { continue: true } } },
      },
      { elicitation: {} },
    );
    const afterCloseJson = (await afterClose.json()) as { result: { content: Array<{ text: string }> } };
    expect(afterCloseJson.result.content[0]?.text).toBe('get_totp: device_offline');
  });
});
