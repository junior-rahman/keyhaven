import { createServer } from 'node:http';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { WebSocketDeviceLinkHub } from './device-link.js';
import { createIntrospectionVerifier } from './oauth.js';
import { NoopPushNotifier, WebhookPushNotifier } from './push.js';
import { createRelayHttpHandler } from './relay-server.js';

function requireEnv(name: string): string {
  const val = process.env[name]?.trim();
  if (!val) {
    console.error(`Missing required environment variable: ${name}`);
    process.exit(1);
  }
  return val;
}

const stateKeyHexOrText = requireEnv('RELAY_STATE_KEY');
const stateKey = /^[0-9a-fA-F]{64,}$/.test(stateKeyHexOrText)
  ? Buffer.from(stateKeyHexOrText, 'hex')
  : new TextEncoder().encode(stateKeyHexOrText);

if (stateKey.byteLength < 32) {
  console.error('RELAY_STATE_KEY must decode to at least 32 bytes');
  process.exit(1);
}

const deviceLinkSecret = requireEnv('RELAY_DEVICE_SECRET');
const issuerUrl = new URL(requireEnv('OAUTH_ISSUER_URL'));
const resourceUrl = new URL(process.env['RELAY_RESOURCE_URL'] ?? 'http://127.0.0.1:8787/mcp');
const introspectionUrl = requireEnv('OAUTH_INTROSPECTION_URL');
const oauthClientId = requireEnv('OAUTH_CLIENT_ID');
const oauthClientSecret = requireEnv('OAUTH_CLIENT_SECRET');

const pushUrl = process.env['PUSH_WEBHOOK_URL']?.trim();
const pushNotifier = pushUrl
  ? new WebhookPushNotifier(pushUrl, process.env['PUSH_WEBHOOK_SECRET'])
  : new NoopPushNotifier();

const deviceLink = new WebSocketDeviceLinkHub();
const requiredScopes = (process.env['OAUTH_REQUIRED_SCOPES'] ?? 'keyhaven:totp keyhaven:search')
  .split(/\s+/)
  .map((s) => s.trim())
  .filter((s) => s.length > 0);
const oauthVerifier = createIntrospectionVerifier({
  introspectionUrl,
  clientId: oauthClientId,
  clientSecret: oauthClientSecret,
  expectedAudience: resourceUrl.href,
});

const httpHandler = createRelayHttpHandler({
  stateKey,
  deviceLink,
  pushNotifier,
  oauthVerifier,
  issuerUrl,
  resourceUrl,
  requiredScopes,
});

const nodeMcpHandler = toNodeHandler({ fetch: httpHandler });
const port = Number(process.env['PORT'] ?? '8787');
const server = createServer((req, res) => {
  void nodeMcpHandler(req, res);
});
deviceLink.attachToServer(server, { deviceLinkSecret, path: '/device-link' });

server.listen(port, '127.0.0.1', () => {
  console.error(`Keyhaven relay listening on http://127.0.0.1:${port}`);
});
