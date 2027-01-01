import { normalizeOrigin } from './fill-guard.js';
import type {
  HostBridge,
  NativeFillResponse,
  NativePairResponse,
  NativeSaveResponse,
  NativeSearchResponse,
  NativeStatusResponse,
  PendingSaveOffer,
  PopupRequest,
  SearchItemMeta,
} from './types.js';

export interface ExtensionStatusView {
  ok: boolean;
  paired: boolean;
  locked: boolean;
  strict: boolean;
  tabId: number | null;
  origin: string | null;
  pendingSave: { origin: string; title: string; username: string } | null;
  error?: string;
}

export class BackgroundController {
  // Held strictly in service-worker memory (never written to storage).
  private readonly pendingSaves = new Map<number, PendingSaveOffer>();

  constructor(private readonly bridge: HostBridge) {}

  clearTabState(tabId: number): void {
    this.pendingSaves.delete(tabId);
  }

  onTabNavigated(tabId: number, newUrl?: string): void {
    const pending = this.pendingSaves.get(tabId);
    if (!pending) return;
    const newOrigin = newUrl ? normalizeOrigin(newUrl) : null;
    if (newOrigin !== pending.origin) {
      this.pendingSaves.delete(tabId);
    }
  }

  async pair(code: string): Promise<NativePairResponse> {
    const resp = await this.bridge.sendNative<NativePairResponse>({
      command: 'pair',
      code,
    });
    if (resp.ok && resp.paired && resp.sessionToken) {
      await this.bridge.setSessionToken(resp.sessionToken);
    }
    return resp;
  }

  async getStatus(explicitTabId?: number): Promise<ExtensionStatusView> {
    const tab = typeof explicitTabId === 'number'
      ? await this.bridge.getTab(explicitTabId)
      : await this.bridge.getActiveTab();
    const tabId = typeof tab?.id === 'number' ? tab.id : null;
    const origin = tab?.url ? normalizeOrigin(tab.url) : null;
    const sessionToken = await this.bridge.getSessionToken();

    const st = await this.bridge.sendNative<NativeStatusResponse>({
      command: 'status',
      sessionToken,
    });

    const offer = tabId !== null ? this.pendingSaves.get(tabId) : undefined;
    const matchingOffer = offer && origin === offer.origin
      ? { origin: offer.origin, title: offer.title, username: offer.username }
      : null;

    return {
      ok: st.ok,
      paired: Boolean(st.paired),
      locked: Boolean(st.locked ?? true),
      strict: Boolean(st.strict ?? false),
      tabId,
      origin,
      pendingSave: matchingOffer,
      error: st.error,
    };
  }

  async searchForTab(tabId: number, query = ''): Promise<{ ok: boolean; locked: boolean; items: SearchItemMeta[]; origin: string | null; error?: string }> {
    const sessionToken = await this.bridge.getSessionToken();
    if (!sessionToken) {
      return { ok: false, locked: true, items: [], origin: null, error: 'Extension is not paired' };
    }
    const tab = await this.bridge.getTab(tabId);
    const origin = tab?.url ? normalizeOrigin(tab.url) : null;
    if (!origin) {
      return { ok: false, locked: false, items: [], origin: null, error: 'Unsupported tab URL' };
    }
    const resp = await this.bridge.sendNative<NativeSearchResponse>({
      command: 'search',
      sessionToken,
      origin,
      query,
    });
    if (!resp.ok) {
      return { ok: false, locked: Boolean(resp.locked), items: [], origin, error: resp.error };
    }
    return {
      ok: true,
      locked: Boolean(resp.locked),
      items: resp.items ?? [],
      origin,
    };
  }

  async fillTab(tabId: number, itemId: string): Promise<{ ok: boolean; status: string; error?: string }> {
    const sessionToken = await this.bridge.getSessionToken();
    if (!sessionToken) {
      return { ok: false, status: 'unpaired', error: 'Extension is not paired' };
    }
    const tabBefore = await this.bridge.getTab(tabId);
    const expectedOrigin = tabBefore?.url ? normalizeOrigin(tabBefore.url) : null;
    if (!expectedOrigin) {
      return { ok: false, status: 'no_matching_tab', error: 'Unsupported tab URL' };
    }

    const resp = await this.bridge.sendNative<NativeFillResponse>({
      command: 'fill',
      sessionToken,
      itemId,
      tabId,
      origin: expectedOrigin,
    });
    if (!resp.ok) {
      return { ok: false, status: resp.status ?? 'denied', error: resp.error };
    }
    if (resp.status !== 'filled' || typeof resp.password !== 'string') {
      return { ok: true, status: resp.status ?? 'denied' };
    }

    // Re-read authoritative tab URL from browser before filling to defeat navigation races.
    const tabAfter = await this.bridge.getTab(tabId);
    const liveOrigin = tabAfter?.url ? normalizeOrigin(tabAfter.url) : null;
    if (!liveOrigin || liveOrigin !== expectedOrigin || resp.tabId !== tabId || resp.origin !== expectedOrigin) {
      return { ok: false, status: 'no_matching_tab', error: 'Tab changed origin during approval' };
    }

    const frameRes = await this.bridge.sendToTopFrame(tabId, {
      type: 'KEYHAVEN_FILL',
      tabId,
      origin: expectedOrigin,
      username: resp.username,
      password: resp.password,
    });
    if (!frameRes.filled) {
      return { ok: false, status: frameRes.reason ?? 'fill_failed' };
    }
    return { ok: true, status: 'filled' };
  }

  recordSubmittedLogin(
    tabId: number,
    senderFrameId: number,
    senderTabUrl: string | undefined,
    submission: { origin: string; title: string; username: string; password: string },
  ): { accepted: boolean } {
    if (senderFrameId !== 0 || !senderTabUrl) {
      return { accepted: false };
    }
    const authoritativeOrigin = normalizeOrigin(senderTabUrl);
    const claimedOrigin = normalizeOrigin(submission.origin);
    if (!authoritativeOrigin || !claimedOrigin || authoritativeOrigin !== claimedOrigin || !submission.password) {
      return { accepted: false };
    }
    this.pendingSaves.set(tabId, {
      tabId,
      origin: authoritativeOrigin,
      title: submission.title.slice(0, 120),
      username: submission.username,
      password: submission.password,
    });
    return { accepted: true };
  }

  async confirmSaveLogin(tabId: number): Promise<NativeSaveResponse> {
    const pending = this.pendingSaves.get(tabId);
    if (!pending) {
      return { ok: false, error: 'No pending login to save for this tab' };
    }
    const sessionToken = await this.bridge.getSessionToken();
    if (!sessionToken) {
      return { ok: false, error: 'Extension is not paired' };
    }
    const resp = await this.bridge.sendNative<NativeSaveResponse>({
      command: 'save_login',
      sessionToken,
      origin: pending.origin,
      title: pending.title,
      username: pending.username,
      password: pending.password,
    });
    if (resp.ok) {
      this.pendingSaves.delete(tabId);
    }
    return resp;
  }

  async handleRuntimeMessage(
    msg: PopupRequest,
    sender: { tabId?: number; frameId?: number; tabUrl?: string },
  ): Promise<unknown> {
    const fromTab = typeof sender.tabId === 'number';
    if (msg.type === 'KEYHAVEN_LOGIN_SUBMITTED') {
      if (!fromTab || typeof sender.frameId !== 'number') {
        return { accepted: false };
      }
      return this.recordSubmittedLogin(sender.tabId as number, sender.frameId, sender.tabUrl, msg);
    }
    if (fromTab) {
      return { ok: false, error: 'privileged_command_from_tab_rejected' };
    }
    switch (msg.type) {
      case 'KEYHAVEN_STATUS':
        return this.getStatus(msg.tabId);
      case 'KEYHAVEN_PAIR':
        return this.pair(msg.code);
      case 'KEYHAVEN_SEARCH':
        return this.searchForTab(msg.tabId, msg.query);
      case 'KEYHAVEN_TRIGGER_FILL':
        return this.fillTab(msg.tabId, msg.itemId);
      case 'KEYHAVEN_SAVE_CONFIRM':
        return this.confirmSaveLogin(msg.tabId);
      case 'KEYHAVEN_SAVE_DISMISS':
        this.clearTabState(msg.tabId);
        return { ok: true };
    }
  }
}
