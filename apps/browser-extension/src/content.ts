/**
 * Lightweight pre-click content helper: intercepts clicks on high-risk external links
 * when the background worker has already flagged the target URL, without altering page layout.
 */
document.addEventListener(
  "mouseover",
  (event) => {
    const target = event.target as HTMLElement | null;
    const anchor = target?.closest?.("a[href]") as HTMLAnchorElement | null;
    if (!anchor || !anchor.href) return;
    if (anchor.dataset.guardurlChecked === "1") return;
    anchor.dataset.guardurlChecked = "1";

    if (!anchor.href.startsWith("http://") && !anchor.href.startsWith("https://")) {
      return;
    }

    void chrome.runtime
      .sendMessage({ type: "SCAN_URL", url: anchor.href })
      .then((res) => {
        const payload = res as { ok?: boolean; decision?: { verdict?: string; riskScore100?: number } } | undefined;
        if (payload?.ok && payload.decision?.verdict === "BLOCK") {
          anchor.title = `GuardURL Warning: High-risk link (${String(payload.decision.riskScore100 ?? 0)}/100)`;
          anchor.style.outline = "2px solid #e11d48";
          anchor.style.outlineOffset = "2px";
        }
      })
      .catch(() => {
        // Ignore if extension service worker is inactive
      });
  },
  { passive: true },
);
