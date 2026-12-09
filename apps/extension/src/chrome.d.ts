interface ChromeMessageSender {
  id?: string;
  tab?: { id?: number; url?: string; title?: string };
  frameId?: number;
}

declare const chrome: {
  runtime: {
    readonly id: string;
    sendNativeMessage(application: string, message: unknown): Promise<unknown>;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: {
      addListener(
        callback: (
          message: unknown,
          sender: ChromeMessageSender,
          sendResponse: (response?: unknown) => void,
        ) => boolean | void,
      ): void;
    };
  };
  tabs: {
    get(tabId: number): Promise<{ id?: number; url?: string; title?: string }>;
    query(queryInfo: { active?: boolean; currentWindow?: boolean }): Promise<Array<{ id?: number; url?: string; title?: string }>>;
    sendMessage(tabId: number, message: unknown, options?: { frameId?: number }): Promise<unknown>;
    onRemoved: {
      addListener(callback: (tabId: number) => void): void;
    };
    onUpdated: {
      addListener(callback: (tabId: number, changeInfo: { url?: string }) => void): void;
    };
  };
  storage: {
    local: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string[]): Promise<void>;
    };
    session: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(keys: string[]): Promise<void>;
    };
  };
};
