# GuardURL Live Platform Walkthrough Script

Use this step-by-step walkthrough against `http://127.0.0.1:3000`:

1. **Zero-Trust Workspace Sign-In (`0:00 – 0:25`)**
   - Click **Sign In** -> **Use demo admin credentials** (`admin@demo-soc.guardurl.local`) -> **Sign In**.
   - Show the active `GuardURL Enterprise SOC · Admin` badge and live per-minute check quota (`5000/min` on Enterprise).

2. **Sub-40ms URL Scanner, Radial Risk Dial & Deep Analysis (`0:25 – 1:05`)**
   - Click **Official Python Docs** -> **Scan Link**: `SAFE TO VISIT` (`18 / 100`), plain-English structural indicators, zero technical jargon.
   - Click **Fake PayPal Login** -> **Scan Link**: `PROTECTED · THREAT BLOCKED` (`100 / 100` on precision radial Risk Dial).
   - Scroll to **Deep Analysis** -> click **Run Deep Analysis** to show live public DNS, TLS certificate issuer & expiry, and domain registration age (never loading remote HTML on the user's device).

3. **Bulk Campaign Audit (`/batch`, `1:05 – 1:30`)**
   - Open **Bulk Audit** from the top bar -> click **Run Bulk Security Audit** on the 8-link mixed campaign sample -> show counts (`Blocked`, `Needs Review`, `Safe`) and click **Export CSV Report**.

4. **Real-Time Feed & Explainability (`1:30 – 1:55`)**
   - Switch to **Live Feed** -> confirm `Live Stream Connected` -> select `paypal.verify-account-01.xyz` -> show plain-English **Why GuardURL Made This Decision** risk bars.

5. **AI Security Copilot & Incident Playbooks (`1:55 – 2:20`)**
   - Switch to **AI Copilot** -> click **Investigate Fake PayPal Link** -> show MITRE ATT&CK pattern matches (`T1566.002`, `T1583.001`), step-by-step action checklist, and `Advisory Only · Policy Unchanged`.

6. **Strategic SaaS Monetization, MLOps & Trust Center (`2:20 – 3:00`)**
   - Switch to **Plans & Keys**: show `Starter Shield ($0)`, `Business Protection ($149/mo)`, `Enterprise Command ($799/mo)`, Team Sizing Estimator, and API Key Vault.
   - Switch to **Analytics**: show `Champion vs. Neural Challenger Gate` (`98.87%` vs `99.20%` PR-AUC, `+29.5` pts Recall@0.1%FPR) and live Signal/Score Drift Monitor.
   - Open **Security** (`/trust`) -> click **Verify Live Defense Shields** to prove SSRF loopback blocking, zero-trust `401` rejection, and AI Copilot advisory lock live.
