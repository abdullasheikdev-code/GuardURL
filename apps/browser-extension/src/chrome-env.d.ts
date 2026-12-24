declare namespace chrome {
  namespace storage {
    interface StorageArea {
      get(keys: string[] | Record<string, unknown>): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    }
    const sync: StorageArea;
    const local: StorageArea;
  }
  namespace tabs {
    interface Tab {
      id?: number;
      url?: string;
    }
    function query(queryInfo: { active?: boolean; currentWindow?: boolean }): Promise<Tab[]>;
    function update(tabId: number, updateProperties: { url?: string }): Promise<Tab>;
  }
  namespace action {
    function setBadgeText(details: { text: string; tabId?: number }): Promise<void>;
    function setBadgeBackgroundColor(details: { color: string; tabId?: number }): Promise<void>;
  }
  namespace webNavigation {
    interface OnBeforeNavigateDetails {
      tabId: number;
      url: string;
      frameId: number;
    }
    const onBeforeNavigate: {
      addListener(callback: (details: OnBeforeNavigateDetails) => void): void;
    };
  }
  namespace runtime {
    function getURL(path: string): string;
    function sendMessage(message: unknown): Promise<unknown>;
    const onMessage: {
      addListener(
        callback: (
          message: unknown,
          sender: { tab?: { id?: number } },
          sendResponse: (response?: unknown) => void,
        ) => boolean | void,
      ): void;
    };
  }
  namespace downloads {
    interface DownloadItem {
      id: number;
      url?: string;
      finalUrl?: string;
      filename?: string;
    }
    function cancel(downloadId: number): Promise<void>;
    const onCreated: {
      addListener(callback: (item: DownloadItem) => void): void;
    };
  }
  namespace notifications {
    function create(options: {
      type: string;
      iconUrl: string;
      title: string;
      message: string;
    }): Promise<string>;
  }
}
