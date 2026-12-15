# GuardURL Browser Extension (Manifest V3)

- **Purpose:** Pre-click URL interception and real-time phishing/malicious link warnings for Chrome and Edge.
- **Owner Phase:** Phase 6 (Frontend & edge)
- **Tech:** Manifest V3 (MV3), TypeScript

## Features
- Intercepts top-level navigations via `chrome.webNavigation.onBeforeNavigate` before risky pages load.
- Redirects high-risk links to a built-in GuardURL warning interstitial (`warning.html`) with a "Go Back to Safety" primary action and optional one-time bypass.
- Skips browser-internal (`chrome://`, `edge://`, `about:`) and loopback addresses automatically.
- Toolbar popup (`popup.html`) shows active tab status, 1-click page scan, protection toggle, and workspace access key setup.

## Build, Test & Load Unpacked
```bash
npm --prefix apps/browser-extension install
npm --prefix apps/browser-extension test
npm --prefix apps/browser-extension run build
```
Then open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select `apps/browser-extension/dist`.
