const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("target") ?? "";
const host = params.get("host") ?? "Unknown website";
const score = params.get("score") ?? "";
const summary = params.get("summary") ?? "";

const hostEl = document.getElementById("hostText");
const scoreEl = document.getElementById("scoreText");
const summaryEl = document.getElementById("summaryText");
const backBtn = document.getElementById("backBtn");
const proceedBtn = document.getElementById("proceedBtn");

if (hostEl) hostEl.textContent = host;
if (scoreEl && score) scoreEl.textContent = `Threat Risk Index: ${score} / 100`;
if (summaryEl && summary) summaryEl.textContent = summary;

backBtn?.addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.href = "about:blank";
  }
});

proceedBtn?.addEventListener("click", () => {
  if (!targetUrl) return;
  void chrome.runtime.sendMessage({ type: "BYPASS_ONCE", url: targetUrl });
});
