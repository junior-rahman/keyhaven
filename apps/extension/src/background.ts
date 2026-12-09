import { BackgroundController } from './background-controller.js';
import type { FillPayload, FrameFillResult, HostBridge, PopupRequest, TabInfo } from './types.js';

const NATIVE_HOST_ID = 'com.keyhaven.native_host';
const SESSION_STORAGE_KEY = 'khExtensionSessionToken';

const chromeBridge: HostBridge = {
  async sendNative<T extends object>(request: Record<string, unknown>): Promise<T> {
    const resp = await chrome.runtime.sendNativeMessage(NATIVE_HOST_ID, request);
    return resp as T;
  },
  async getTab(tabId: number): Promise<TabInfo | null> {
    try {
      return await chrome.tabs.get(tabId);
    } catch {
      return null;
    }
  },
  async getActiveTab(): Promise<TabInfo | null> {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs[0] ?? null;
  },
  async sendToTopFrame(tabId: number, payload: FillPayload): Promise<FrameFillResult> {
    const res = await chrome.tabs.sendMessage(tabId, payload, { frameId: 0 });
    return res as FrameFillResult;
  },
  async getSessionToken(): Promise<string | null> {
    const data = await chrome.storage.session.get([SESSION_STORAGE_KEY]);
    const val = data[SESSION_STORAGE_KEY];
    return typeof val === 'string' && val.length > 0 ? val : null;
  },
  async setSessionToken(token: string | null): Promise<void> {
    if (token === null) {
      await chrome.storage.session.remove([SESSION_STORAGE_KEY]);
      return;
    }
    await chrome.storage.session.set({ [SESSION_STORAGE_KEY]: token });
  },
};

const controller = new BackgroundController(chromeBridge);

chrome.tabs.onRemoved.addListener((tabId) => {
  controller.clearTabState(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (typeof changeInfo.url === 'string') {
    controller.onTabNavigated(tabId, changeInfo.url);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'forbidden_sender' });
    return false;
  }
  const req = message as PopupRequest;
  void controller
    .handleRuntimeMessage(req, {
      tabId: sender.tab?.id,
      frameId: sender.frameId,
      tabUrl: sender.tab?.url,
    })
    .then(sendResponse, (err: unknown) => {
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
    });
  return true;
});
