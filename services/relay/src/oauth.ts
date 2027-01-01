import { OAuthError, OAuthErrorCode, type AuthInfo, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

const IntrospectionResponseSchema = z.object({
  active: z.boolean(),
  exp: z.number().optional(),
  sub: z.string().optional(),
  client_id: z.string().optional(),
  scope: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
});

export interface IntrospectionVerifierOptions {
  introspectionUrl: string;
  clientId: string;
  clientSecret: string;
  expectedAudience?: string;
  fetchFn?: typeof fetch;
  nowEpochSeconds?: () => number;
}

/**
 * Verifies OAuth bearer tokens against an external maintained OAuth 2.0 provider
 * via RFC 7662 token introspection (never hand-rolling OAuth authorization/issuance).
 */
export function createIntrospectionVerifier(opts: IntrospectionVerifierOptions): OAuthTokenVerifier {
  const fetchFn = opts.fetchFn ?? fetch;
  const nowSec = opts.nowEpochSeconds ?? (() => Math.floor(Date.now() / 1000));

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const credentials = Buffer.from(`${opts.clientId}:${opts.clientSecret}`, 'utf8').toString('base64');
      const body = new URLSearchParams({ token });

      let resp: Response;
      try {
        resp = await fetchFn(opts.introspectionUrl, {
          method: 'POST',
          headers: {
            authorization: `Basic ${credentials}`,
            'content-type': 'application/x-www-form-urlencoded',
          },
          body: body.toString(),
        });
      } catch (err) {
        throw new OAuthError(OAuthErrorCode.ServerError, `OAuth introspection unavailable: ${String(err)}`);
      }

      if (!resp.ok) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, `Introspection returned HTTP ${resp.status}`);
      }

      const raw: unknown = await resp.json().catch(() => null);
      const parsed = IntrospectionResponseSchema.safeParse(raw);
      if (!parsed.success || !parsed.data.active) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is inactive or malformed');
      }

      const data = parsed.data;
      if (typeof data.exp !== 'number' || data.exp <= nowSec()) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is missing exp or expired');
      }

      const subject = data.sub?.trim();
      if (!subject) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is missing subject claim');
      }

      if (opts.expectedAudience) {
        const audList = typeof data.aud === 'string' ? [data.aud] : (data.aud ?? []);
        if (!audList.includes(opts.expectedAudience)) {
          throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token audience mismatch');
        }
      }

      const scopes = (data.scope ?? '')
        .split(/\s+/)
        .map((s) => s.trim())
        .filter((s) => s.length > 0);

      return {
        token,
        clientId: data.client_id ?? subject,
        scopes,
        expiresAt: data.exp,
        extra: { sub: subject },
      };
    },
  };
}
