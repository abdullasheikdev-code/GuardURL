import {
  VerdictCache,
  buildWarningPageUrl,
  scanUrlWithGateway,
  shouldInspectUrl,
} from "./scanner.js";
import { assessDownloadSafety } from "./downloads.js";
import { DEFAULT_SETTINGS, type ExtensionSettings, type ScanDecision } from "./types.js";

const cache = new VerdictCache(120_000);
const bypassedUrls = new Set<string>();
const lastDecisionByTab = new Map<number, ScanDecision>();

async function loadSettings(): Promise<ExtensionSettings> {
  const stored = await chrome.storage.sync.get({
    enabled: DEFAULT_SETTINGS.enabled,
    gatewayUrl: DEFAULT_SETTINGS.gatewayUrl,
    apiKey: DEFAULT_SETTINGS.apiKey,
  });
  return {
    enabled: Boolean(stored.enabled),
    gatewayUrl: typeof stored.gatewayUrl === "string" && stored.gatewayUrl ? stored.gatewayUrl : DEFAULT_SETTINGS.gatewayUrl,
    apiKey: typeof stored.apiKey === "string" ? stored.apiKey : "",
  };
}

async function applyBadge(tabId: number, decision: ScanDecision): Promise<void> {
  if (decision.verdict === "BLOCK") {
    await chrome.action.setBadgeText({ tabId, text: "RISK" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#be123c" });
  } else if (decision.verdict === "WARN") {
    await chrome.action.setBadgeText({ tabId, text: "WARN" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#d97706" });
  } else {
    await chrome.action.setBadgeText({ tabId, text: "SAFE" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#047857" });
  }
}

async function inspectUrl(url: string, force = false): Promise<ScanDecision | null> {
  const settings = await loadSettings();
  if (!settings.enabled || !settings.apiKey.trim()) return null;
  if (!shouldInspectUrl(url)) return null;
  if (!force) {
    const cached = cache.get(url);
    if (cached) return cached;
  }
  const decision = await scanUrlWithGateway(url, settings);
  cache.set(decision);
  return decision;
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  if (bypassedUrls.has(details.url)) {
    bypassedUrls.delete(details.url);
    return;
  }

  void (async () => {
    try {
      const decision = await inspectUrl(details.url);
      if (!decision) return;
      lastDecisionByTab.set(details.tabId, decision);
      await applyBadge(details.tabId, decision);

      if (decision.verdict === "BLOCK") {
        const warningUrl = buildWarningPageUrl(chrome.runtime.getURL("warning.html"), decision);
        await chrome.tabs.update(details.tabId, { url: warningUrl });
      }
    } catch {
      // Never block browsing or falsely claim SAFE on API outage: display neutral N/A badge.
      await chrome.action.setBadgeText({ tabId: details.tabId, text: "N/A" });
      await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#64748b" });
    }
  })();
});

chrome.runtime.onMessage.addListener((rawMsg, sender, sendResponse) => {
  const msg = rawMsg as { type?: string; url?: string; tabId?: number };
  if (msg.type === "BYPASS_ONCE" && typeof msg.url === "string") {
    bypassedUrls.add(msg.url);
    if (sender.tab?.id !== undefined) {
      void chrome.tabs.update(sender.tab.id, { url: msg.url });
    }
    sendResponse({ ok: true });
    return false;
  }

  if (msg.type === "GET_TAB_DECISION" && typeof msg.tabId === "number") {
    sendResponse({ decision: lastDecisionByTab.get(msg.tabId) ?? null });
    return false;
  }

  if (msg.type === "SCAN_URL" && typeof msg.url === "string") {
    void (async () => {
      try {
        const decision = await inspectUrl(msg.url!, true);
        if (decision && typeof msg.tabId === "number") {
          lastDecisionByTab.set(msg.tabId, decision);
          await applyBadge(msg.tabId, decision);
        }
        sendResponse({ ok: true, decision });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err instanceof Error ? err.message : "Unable to reach GuardURL protection service.",
        });
      }
    })();
    return true;
  }

  return false;
});

chrome.downloads?.onCreated.addListener((item) => {
  const srcUrl = item.finalUrl || item.url || "";
  if (!shouldInspectUrl(srcUrl)) return;
  void (async () => {
    try {
      const decision = await inspectUrl(srcUrl);
      const assess = assessDownloadSafety(item.filename || "", srcUrl, decision);
      if (assess.shouldBlock) {
        await chrome.downloads.cancel(item.id);
        await chrome.notifications.create({
          type: "basic",
          iconUrl: "icon128.png",
          title: "GuardURL Blocked Dangerous Download",
          message: assess.reason,
        });
      }
    } catch {
      // Fail-safe without crashing worker on gateway outage
    }
  })();
});
