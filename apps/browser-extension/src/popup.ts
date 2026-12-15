import { DEFAULT_SETTINGS, type ScanDecision } from "./types.js";

const enabledToggle = document.getElementById("enabledToggle") as HTMLInputElement;
const gatewayInput = document.getElementById("gatewayInput") as HTMLInputElement;
const apiKeyInput = document.getElementById("apiKeyInput") as HTMLInputElement;
const saveBtn = document.getElementById("saveBtn") as HTMLButtonElement;
const saveStatus = document.getElementById("saveStatus") as HTMLDivElement;
const scanNowBtn = document.getElementById("scanNowBtn") as HTMLButtonElement;
const verdictBadge = document.getElementById("verdictBadge") as HTMLSpanElement;
const currentHost = document.getElementById("currentHost") as HTMLDivElement;
const verdictSummary = document.getElementById("verdictSummary") as HTMLDivElement;

function renderDecision(decision: ScanDecision): void {
  currentHost.textContent = decision.host;
  verdictSummary.textContent = `${decision.summary} (Risk: ${String(decision.riskScore100)} / 100)`;
  verdictBadge.className = "status-pill";
  if (decision.verdict === "BLOCK") {
    verdictBadge.classList.add("block");
    verdictBadge.textContent = "Threat Blocked";
  } else if (decision.verdict === "WARN") {
    verdictBadge.classList.add("warn");
    verdictBadge.textContent = "Caution";
  } else {
    verdictBadge.classList.add("safe");
    verdictBadge.textContent = "Verified Safe";
  }
}

async function init(): Promise<void> {
  const stored = await chrome.storage.sync.get({
    enabled: DEFAULT_SETTINGS.enabled,
    gatewayUrl: DEFAULT_SETTINGS.gatewayUrl,
    apiKey: DEFAULT_SETTINGS.apiKey,
  });
  enabledToggle.checked = Boolean(stored.enabled);
  gatewayInput.value = typeof stored.gatewayUrl === "string" ? stored.gatewayUrl : DEFAULT_SETTINGS.gatewayUrl;
  apiKeyInput.value = typeof stored.apiKey === "string" ? stored.apiKey : "";

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url) {
    try {
      currentHost.textContent = new URL(tab.url).hostname;
    } catch {
      currentHost.textContent = tab.url;
    }
  }
  if (tab?.id !== undefined) {
    const res = (await chrome.runtime.sendMessage({
      type: "GET_TAB_DECISION",
      tabId: tab.id,
    })) as { decision?: ScanDecision | null };
    if (res?.decision) {
      renderDecision(res.decision);
    }
  }
}

saveBtn.addEventListener("click", () => {
  void (async () => {
    await chrome.storage.sync.set({
      enabled: enabledToggle.checked,
      gatewayUrl: gatewayInput.value.trim() || DEFAULT_SETTINGS.gatewayUrl,
      apiKey: apiKeyInput.value.trim(),
    });
    saveStatus.textContent = "Settings saved.";
  })();
});

enabledToggle.addEventListener("change", () => {
  void chrome.storage.sync.set({ enabled: enabledToggle.checked });
});

scanNowBtn.addEventListener("click", () => {
  void (async () => {
    scanNowBtn.disabled = true;
    scanNowBtn.textContent = "Checking…";
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url) {
        verdictSummary.textContent = "No active webpage found in this tab.";
        return;
      }
      const res = (await chrome.runtime.sendMessage({
        type: "SCAN_URL",
        url: tab.url,
        tabId: tab.id,
      })) as { ok?: boolean; decision?: ScanDecision | null; error?: string };
      if (!res?.ok) {
        verdictSummary.textContent = res?.error ?? "Unable to check this page right now.";
      } else if (!res.decision) {
        verdictSummary.textContent = "Add a Workspace Access Key below to enable live page checks.";
      } else {
        renderDecision(res.decision);
      }
    } finally {
      scanNowBtn.disabled = false;
      scanNowBtn.textContent = "Check Current Page";
    }
  })();
});

void init();
