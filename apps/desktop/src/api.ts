export type LockState = 'locked' | 'unlocked' | 'ai_paused';

export interface AppSettings {
  strict: boolean;
  aiEnabled: boolean;
  aiRevealEnabled: boolean;
  idleLockSecs: number;
}

export interface RuntimeStatus {
  vaultLoaded: boolean;
  lockState: LockState;
  quickUnlockEnabled: boolean;
  vaultId: string | null;
  settings: AppSettings;
  aiBlocked: boolean;
}

export interface AiPolicy {
  visible: boolean;
  fill: 'never' | 'ask';
  totp: 'never' | 'ask';
  reveal: 'never' | 'ask';
}

export interface ItemMeta {
  id: string;
  ver: number;
  title: string;
  tags: string[];
  favorite: boolean;
  ai: AiPolicy;
  createdBy: 'you' | 'ai';
  updatedAt: string;
  kind: string;
}

export interface ItemDetail {
  id: string;
  ver: number;
  updatedAt: string;
  title: string;
  kind: string;
  username?: string;
  sites: string[];
  notes?: string;
}

export interface ProfileScopes {
  read: boolean;
  write: boolean;
  fill: boolean;
  reveal: boolean;
}

export interface ProfileInfo {
  id: string;
  kind: 'ai' | 'extension' | 'cli';
  scopes: ProfileScopes;
  enabled: boolean;
  createdAt: string;
}

export interface CreatedProfileResult {
  info: ProfileInfo;
  tokenB64: string;
  tokenPath: string;
}

export interface AuditRecord {
  seq: number;
  at: string;
  entry: Record<string, unknown>;
}

export interface PendingApproval {
  requestId: string;
  profile: string;
  action: string;
  peer: string;
  itemTitle: string | null;
  target: string | null;
  reasonFromAi: string | null;
  ttlSecs: number;
}

export interface CreatedVaultSecrets {
  vaultId: string;
  secretKeyHex: string;
  recoveryKeyHex: string;
}

interface TauriWindow extends Window {
  __TAURI__?: {
    core: {
      invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
    };
    event: {
      listen<T>(event: string, handler: (event: { payload: T }) => void): Promise<() => void>;
    };
  };
}

function tauriCore(): NonNullable<TauriWindow['__TAURI__']>['core'] {
  const api = (window as TauriWindow).__TAURI__;
  if (!api?.core) {
    throw new Error('Keyhaven desktop runtime is unavailable.');
  }
  return api.core;
}

export async function invokeCmd<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return tauriCore().invoke<T>(cmd, args);
}

export async function listenEvent<T>(event: string, handler: (payload: T) => void): Promise<() => void> {
  const api = (window as TauriWindow).__TAURI__;
  if (!api?.event) {
    return () => {};
  }
  return api.event.listen<T>(event, (ev) => {
    handler(ev.payload);
  });
}
