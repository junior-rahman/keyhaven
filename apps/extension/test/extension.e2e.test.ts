import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { BackgroundController } from '../src/background-controller.js';
import { canFillFrame, fillLoginElementPair } from '../src/fill-guard.js';
import type { FillPayload, FrameFillResult, HostBridge, TabInfo } from '../src/types.js';

interface HarnessOptions {
  initialUrl: string;
  validCode?: string;
  savedItems: Map<string, { title: string; origin: string; username: string; password: string }>;
  switchTabUrlOnFillTo?: string;
  topFrameIsIframe?: boolean;
}

function createFakeHostHarness(opts: HarnessOptions) {
  let sessionToken: string | null = null;
  let tabUrl = opts.initialUrl;
  let storedToken: string | null = null;
  let pairingConsumed = false;
  let lastFillDispatch: { tabId: number; payload: FillPayload } | null = null;
  const savedLogins: Array<Record<string, unknown>> = [];

  const mockUserInput = {
    value: '',
    disabled: false,
    readOnly: false,
    form: null as unknown,
    dispatchEvent: () => true,
  };
  const mockPassInput = {
    value: '',
    disabled: false,
    readOnly: false,
    form: null as unknown,
    dispatchEvent: () => true,
  };
  const mockForm = {
    querySelectorAll: () => [mockUserInput, mockPassInput],
  };
  mockUserInput.form = mockForm;
  mockPassInput.form = mockForm;

  const mockRoot = {
    querySelector: (selector: string) => (selector.includes('password') ? mockPassInput : null),
    querySelectorAll: () => [mockUserInput, mockPassInput],
  } as unknown as ParentNode;

  const bridge: HostBridge = {
    sendNative<T extends object>(request: Record<string, unknown>): Promise<T> {
      const cmd = request['command'];
      if (cmd === 'status') {
        return Promise.resolve({
          ok: true,
          paired: Boolean(request['sessionToken'] && request['sessionToken'] === sessionToken),
          locked: false,
          strict: false,
        } as unknown as T);
      }
      if (cmd === 'pair') {
        const expected = opts.validCode ?? 'ABCD-2345';
        if (pairingConsumed || request['code'] !== expected) {
          return Promise.resolve({ ok: false, error: 'invalid or expired pairing code' } as unknown as T);
        }
        pairingConsumed = true;
        sessionToken = 'ext-session-token-1';
        return Promise.resolve({ ok: true, paired: true, sessionToken } as unknown as T);
      }
      if (request['sessionToken'] !== sessionToken || !sessionToken) {
        return Promise.resolve({ ok: false, error: 'extension session is not paired' } as unknown as T);
      }
      if (cmd === 'search') {
        const reqOrigin = request['origin'];
        const items = [...opts.savedItems.entries()]
          .filter(([, item]) => item.origin === reqOrigin)
          .map(([id, item]) => ({
            id,
            title: item.title,
            kind: 'login',
            username: item.username,
            site: item.origin,
            tags: [],
            favorite: false,
            updatedAt: '2026-12-08T00:00:00Z',
          }));
        return Promise.resolve({ ok: true, locked: false, items } as unknown as T);
      }
      if (cmd === 'fill') {
        const item = opts.savedItems.get(String(request['itemId']));
        if (!item) {
          return Promise.resolve({ ok: true, status: 'not_found' } as unknown as T);
        }
        // Core enforces exact/PSL site match — simulate core refusal on mismatch.
        if (item.origin !== request['origin']) {
          return Promise.resolve({ ok: true, status: 'no_matching_tab' } as unknown as T);
        }
        if (opts.switchTabUrlOnFillTo) {
          tabUrl = opts.switchTabUrlOnFillTo;
        }
        return Promise.resolve({
          ok: true,
          status: 'filled',
          tabId: request['tabId'],
          origin: item.origin,
          username: item.username,
          password: item.password,
        } as unknown as T);
      }
      if (cmd === 'save_login') {
        savedLogins.push(request);
        return Promise.resolve({ ok: true, status: 'created', itemId: 'new-item-1' } as unknown as T);
      }
      return Promise.resolve({ ok: false, error: 'unknown command' } as unknown as T);
    },
    getTab(tabId: number): Promise<TabInfo | null> {
      return Promise.resolve({ id: tabId, url: tabUrl, title: 'Login' });
    },
    getActiveTab(): Promise<TabInfo | null> {
      return Promise.resolve({ id: 7, url: tabUrl, title: 'Login' });
    },
    sendToTopFrame(tabId: number, payload: FillPayload): Promise<FrameFillResult> {
      lastFillDispatch = { tabId, payload };
      const frameOrigin = new URL(tabUrl).origin;
      return Promise.resolve(fillLoginElementPair(mockRoot, payload, frameOrigin, !opts.topFrameIsIframe));
    },
    getSessionToken(): Promise<string | null> {
      return Promise.resolve(storedToken);
    },
    setSessionToken(token: string | null): Promise<void> {
      storedToken = token;
      return Promise.resolve();
    },
  };

  return {
    controller: new BackgroundController(bridge),
    setTabUrl: (url: string) => {
      tabUrl = url;
    },
    getInputs: () => ({ username: mockUserInput.value, password: mockPassInput.value }),
    getLastDispatch: () => lastFillDispatch,
    savedLogins,
  };
}

describe('MV3 browser extension end-to-end security boundaries', () => {
  it('enforces one-time pairing, tab-bound fill, look-alike/PSL/IP guards, and cross-origin iframe refusal', async () => {
    const saved = new Map([
      ['id-gh', { title: 'GitHub', origin: 'https://github.com', username: 'juel', password: 'PW-GH-1' }],
      ['id-alice', { title: 'Alice Pages', origin: 'https://alice.github.io', username: 'alice', password: 'PW-ALICE' }],
      ['id-ip', { title: 'LAN Box', origin: 'https://192.168.1.50:8080', username: 'admin', password: 'PW-LAN' }],
    ]);

    const h = createFakeHostHarness({ initialUrl: 'https://github.com/login', savedItems: saved });

    // Unpaired search/fill fails.
    expect((await h.controller.searchForTab(7)).ok).toBe(false);
    expect((await h.controller.fillTab(7, 'id-gh')).status).toBe('unpaired');

    // Wrong code fails; valid code pairs once; replay fails.
    expect((await h.controller.pair('WRONG-11')).ok).toBe(false);
    expect((await h.controller.pair('ABCD-2345')).paired).toBe(true);
    expect((await h.controller.pair('ABCD-2345')).ok).toBe(false);

    // Matching origin fills username & password exclusively on frameId 0.
    const okGh = await h.controller.fillTab(7, 'id-gh');
    expect(okGh).toEqual({ ok: true, status: 'filled' });
    expect(h.getInputs()).toEqual({ username: 'juel', password: 'PW-GH-1' });
    expect(h.getLastDispatch()?.tabId).toBe(7);

    // Look-alike domain refused.
    h.setTabUrl('https://g1thub.com/login');
    expect((await h.controller.fillTab(7, 'id-gh')).status).toBe('no_matching_tab');

    // Shared hosting PSL isolation: mallory.github.io refused for alice.github.io item.
    h.setTabUrl('https://mallory.github.io/login');
    expect((await h.controller.fillTab(7, 'id-alice')).status).toBe('no_matching_tab');

    // Exact HTTPS IP + port works, wrong IP/port refused.
    h.setTabUrl('https://192.168.1.50:8080/auth');
    expect(await h.controller.fillTab(7, 'id-ip')).toEqual({ ok: true, status: 'filled' });
    expect(h.getInputs().password).toBe('PW-LAN');

    h.setTabUrl('https://192.168.1.51:8080/auth');
    expect((await h.controller.fillTab(7, 'id-ip')).status).toBe('no_matching_tab');

    // Cross-origin iframe blocked in content guard.
    expect(
      canFillFrame({
        expectedOrigin: 'https://github.com',
        frameOrigin: 'https://evil-embed.example',
        isTopFrame: false,
      }),
    ).toEqual({ allowed: false, reason: 'cross_origin_iframe_blocked' });
  });

  it('refuses fill when the tab navigates away during approval and gates save-new-login to top frame', async () => {
    const saved = new Map([
      ['id-gh', { title: 'GitHub', origin: 'https://github.com', username: 'juel', password: 'PW-GH-1' }],
    ]);
    const h = createFakeHostHarness({
      initialUrl: 'https://github.com/login',
      savedItems: saved,
      switchTabUrlOnFillTo: 'https://attacker.example/steal',
    });
    await h.controller.pair('ABCD-2345');

    const raced = await h.controller.fillTab(7, 'id-gh');
    expect(raced.status).toBe('no_matching_tab');
    expect(h.getInputs().password).toBe('');

    // Iframe login submission is ignored.
    h.setTabUrl('https://example.com/signup');
    expect(
      h.controller.recordSubmittedLogin(7, 42, 'https://example.com/signup', {
        origin: 'https://example.com',
        title: 'Example',
        username: 'u',
        password: 'p',
      }),
    ).toEqual({ accepted: false });

    // Top-frame submission is recorded, saved on confirmation, and cleared on navigation.
    expect(
      h.controller.recordSubmittedLogin(7, 0, 'https://example.com/signup', {
        origin: 'https://example.com',
        title: 'Example Signup',
        username: 'new-user',
        password: 'new-password',
      }),
    ).toEqual({ accepted: true });

    const saveRes = await h.controller.confirmSaveLogin(7);
    expect(saveRes).toEqual({ ok: true, status: 'created', itemId: 'new-item-1' });
    expect(h.savedLogins).toHaveLength(1);

    // After saving, offer is cleared so a second confirm fails cleanly.
    expect((await h.controller.confirmSaveLogin(7)).ok).toBe(false);

    // Non-HTTP navigation (about:blank / data:) also wipes pendingSaves cleanly.
    expect(
      h.controller.recordSubmittedLogin(7, 0, 'https://example.com/signup', {
        origin: 'https://example.com',
        title: 'Example Wipe',
        username: 'u2',
        password: 'p2',
      }),
    ).toEqual({ accepted: true });
    h.controller.onTabNavigated(7, 'about:blank');
    expect((await h.controller.confirmSaveLogin(7)).ok).toBe(false);

    // Tab content-script senders cannot invoke privileged popup commands.
    for (const cmd of [
      { type: 'KEYHAVEN_TRIGGER_FILL', tabId: 7, itemId: 'id-gh' },
      { type: 'KEYHAVEN_SEARCH', tabId: 7, query: '' },
      { type: 'KEYHAVEN_PAIR', code: 'ABCD-2345' },
      { type: 'KEYHAVEN_SAVE_CONFIRM', tabId: 7 },
    ] as const) {
      const rejected = (await h.controller.handleRuntimeMessage(cmd, { tabId: 7, frameId: 0, tabUrl: 'https://evil.example' })) as {
        ok: boolean;
        error?: string;
      };
      expect(rejected.ok).toBe(false);
      expect(rejected.error).toBe('privileged_command_from_tab_rejected');
    }
  });

  it('produces an MV3 manifest enforcing top-frame content script and strict CSP', () => {
    const manifestPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'manifest.json');
    const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as {
      manifest_version: number;
      permissions: string[];
      content_scripts: Array<{ all_frames: boolean }>;
      content_security_policy: { extension_pages: string };
    };
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.permissions).toEqual(['nativeMessaging', 'activeTab', 'storage']);
    expect(manifest.content_scripts[0]?.all_frames).toBe(false);
    expect(manifest.content_security_policy.extension_pages).toBe("script-src 'self'; object-src 'self'");
  });
});
