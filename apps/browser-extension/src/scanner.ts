import type { ExtensionSettings, ScanDecision, ShieldVerdict } from "./types.js";

const SKIP_SCHEMES = new Set([
  "chrome:",
  "chrome-extension:",
  "edge:",
  "about:",
  "data:",
  "blob:",
  "javascript:",
  "view-source:",
]);

const INTERNAL_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "169.254.169.254"]);
const INTERNAL_SUFFIXES = [".local", ".internal", ".localhost", ".lan", ".corp", ".home.arpa"];

function isPrivateOrInternalHost(hostname: string): boolean {
  const h = hostname.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!h) return true;
  if (INTERNAL_HOSTS.has(h)) return true;
  if (INTERNAL_SUFFIXES.some((sfx) => h.endsWith(sfx))) return true;
  if (h.startsWith("fe80:") || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("::ffff:")) {
    return true;
  }
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  const parts = h.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p))) {
    const [a, b] = parts.map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

/**
 * Returns true only for public http(s) URLs that should be intercepted before loading.
 * Browser internal pages, RFC1918/metadata hosts, and loopback addresses are never transmitted.
 */
export function shouldInspectUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (SKIP_SCHEMES.has(parsed.protocol)) return false;
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    if (isPrivateOrInternalHost(parsed.hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

export function classifyApiVerdict(verdict: string, calibratedProb: number): ShieldVerdict {
  const upper = verdict.toUpperCase();
  if (upper === "BLOCK" || upper === "PHISHING" || upper === "MALICIOUS" || calibratedProb >= 0.8) {
    return "BLOCK";
  }
  if (upper === "UNCERTAIN_SLOW_PATH" || upper === "SUSPICIOUS" || calibratedProb >= 0.35) {
    return "WARN";
  }
  return "ALLOW";
}

export function buildWarningPageUrl(extensionBaseUrl: string, decision: ScanDecision): string {
  const params = new URLSearchParams({
    target: decision.url,
    host: decision.host,
    score: String(decision.riskScore100),
    summary: decision.summary,
  });
  return `${extensionBaseUrl}?${params.toString()}`;
}

export class VerdictCache {
  private readonly store = new Map<string, { decision: ScanDecision; expiresAt: number }>();
  private readonly ttlMs: number;

  constructor(ttlMs = 120_000) {
    this.ttlMs = ttlMs;
  }

  get(url: string, now = Date.now()): ScanDecision | null {
    const hit = this.store.get(url);
    if (!hit) return null;
    if (hit.expiresAt <= now) {
      this.store.delete(url);
      return null;
    }
    return hit.decision;
  }

  set(decision: ScanDecision, now = Date.now()): void {
    this.store.set(decision.url, { decision, expiresAt: now + this.ttlMs });
    if (this.store.size > 250) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey) this.store.delete(oldestKey);
    }
  }
}

export async function scanUrlWithGateway(
  url: string,
  settings: ExtensionSettings,
  fetchFn: typeof fetch = fetch,
): Promise<ScanDecision> {
  const parsed = new URL(url);
  const host = parsed.hostname.toLowerCase();
  const base = settings.gatewayUrl.replace(/\/+$/, "");

  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (settings.apiKey.trim()) {
    headers["X-API-Key"] = settings.apiKey.trim();
  }

  const started = Date.now();
  const resp = await fetchFn(`${base}/api/v1/scans/check`, {
    method: "POST",
    headers,
    body: JSON.stringify({ url }),
  });

  if (!resp.ok) {
    throw new Error(`GuardURL returned HTTP ${String(resp.status)}`);
  }

  const data = (await resp.json()) as {
    verdict?: string;
    calibrated_prob?: number;
    risk_score?: number;
  };
  const prob = typeof data.calibrated_prob === "number" ? data.calibrated_prob : (data.risk_score ?? 0);
  const verdict = classifyApiVerdict(data.verdict ?? "ALLOW", prob);
  const riskScore100 = Math.round(Math.min(1, Math.max(0, prob)) * 100);

  const summary =
    verdict === "BLOCK"
      ? "Strong phishing or malicious indicators detected before the page loaded."
      : verdict === "WARN"
        ? "Unusual link structure detected — avoid entering passwords or payment details."
        : "No phishing or malicious indicators detected.";

  return {
    url,
    host,
    verdict,
    riskScore100,
    summary,
    checkedAt: Date.now(),
    latencyMs: Date.now() - started,
  };
}
