export interface SearchItemMeta {
  id: string;
  title: string;
  kind: string;
  username?: string | null;
  site?: string | null;
  tags: string[];
  favorite: boolean;
  updatedAt: string;
}

export interface PendingSaveOffer {
  tabId: number;
  origin: string;
  title: string;
  username: string;
  password: string;
}

export interface FillPayload {
  type: 'KEYHAVEN_FILL';
  tabId: number;
  origin: string;
  username?: string;
  password: string;
}

export interface FrameFillResult {
  filled: boolean;
  reason?: 'cross_origin_iframe_blocked' | 'origin_mismatch' | 'tab_mismatch' | 'no_password_input';
}

export interface NativePairResponse {
  ok: boolean;
  paired?: boolean;
  sessionToken?: string;
  error?: string;
}

export interface NativeStatusResponse {
  ok: boolean;
  paired: boolean;
  locked?: boolean;
  strict?: boolean;
  error?: string;
}

export interface NativeSearchResponse {
  ok: boolean;
  locked?: boolean;
  items?: SearchItemMeta[];
  error?: string;
}

export interface NativeFillResponse {
  ok: boolean;
  status?: string;
  tabId?: number;
  origin?: string;
  username?: string;
  password?: string;
  error?: string;
}

export interface NativeSaveResponse {
  ok: boolean;
  status?: string;
  itemId?: string | null;
  error?: string;
}

export interface TabInfo {
  id?: number;
  url?: string;
  title?: string;
}

export interface HostBridge {
  sendNative<T extends object>(request: Record<string, unknown>): Promise<T>;
  getTab(tabId: number): Promise<TabInfo | null>;
  getActiveTab(): Promise<TabInfo | null>;
  sendToTopFrame(tabId: number, payload: FillPayload): Promise<FrameFillResult>;
  getSessionToken(): Promise<string | null>;
  setSessionToken(token: string | null): Promise<void>;
}

export type PopupRequest =
  | { type: 'KEYHAVEN_STATUS'; tabId?: number }
  | { type: 'KEYHAVEN_PAIR'; code: string }
  | { type: 'KEYHAVEN_SEARCH'; tabId: number; query?: string }
  | { type: 'KEYHAVEN_TRIGGER_FILL'; tabId: number; itemId: string }
  | { type: 'KEYHAVEN_SAVE_CONFIRM'; tabId: number }
  | { type: 'KEYHAVEN_SAVE_DISMISS'; tabId: number }
  | {
      type: 'KEYHAVEN_LOGIN_SUBMITTED';
      origin: string;
      title: string;
      username: string;
      password: string;
    };
