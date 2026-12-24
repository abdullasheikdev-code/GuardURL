"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  EyeOff,
  Globe,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import { ThreatCinemaStudio } from "@/components/ThreatCinemaStudio";
import { DeepAnalysisPanel, type DeepScanResponse } from "@/components/DeepAnalysisPanel";
import { deriveConnectionType, getRiskTierMeta } from "@/lib/riskTiers";
import type {
  AuthSessionResponse,
  FastPathScanResponse,
  FastPathTelemetryPayload,
  FeedbackRecordResponse,
  OverviewPayload,
  ScanResponsePayload,
  TenantPolicyListResponse,
  UnifiedVerdict,
  Verdict,
} from "@/types/workbench";

interface UrlScannerViewProps {
  overview: OverviewPayload;
  session: AuthSessionResponse | null;
  externalUrl?: string | null;
  onConsumedExternalUrl?: () => void;
  onRateLimitUpdate: (remaining: number | null) => void;
  onOpenAuth: () => void;
}

interface PresetUrl {
  label: string;
  url: string;
}

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "key",
  "api_key",
  "apikey",
  "secret",
  "password",
  "passwd",
  "auth",
  "session",
  "sig",
  "signature",
]);

function sanitizeUrlForPublish(rawUrl: string): string {
  const cleaned = rawUrl.replace(/^(https?:\/\/)([^/@\s]+@)/i, "$1REDACTED@");
  try {
    const parsed = new URL(cleaned);
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
        parsed.searchParams.set(key, "REDACTED");
      }
    }
    return parsed.toString();
  } catch {
    return cleaned;
  }
}

const PRESET_URLS: PresetUrl[] = [
  {
    label: "Official Python Docs",
    url: "https://docs.python.org/3/library/urllib.parse.html",
  },
  {
    label: "Fake PayPal Login",
    url: "http://paypal.verify-account-01.xyz/login/update?session=88412&token=%2Fauth",
  },
  {
    label: "Direct IP Malware Link",
    url: "http://27.222.189.170:53218/i",
  },
  {
    label: "Lookalike Brand Domain",
    url: "https://xn--pple-login-21.xyz/account/secure/update?id=11",
  },
  {
    label: "Online Storefront",
    url: "https://www.furukawashiko-online.shop/c/category/note/XH20",
  },
  {
    label: "Shared Cloud Link",
    url: "https://turingpc.vercel.app/produtos/417040/gift-card-netshoes-30-reais",
  },
];

async function fetchViaControlPlane(
  gatewayPath: string,
  fallbackFastPath: string,
  init?: RequestInit,
): Promise<Response> {
  try {
    const gwRes = await fetch(`/gateway${gatewayPath}`, init);
    if (gwRes.status < 502) {
      return gwRes;
    }
  } catch {
    // Fallback cleanly when gateway proxy is unavailable
  }
  return fetch(`/fastpath${fallbackFastPath}`, init);
}

function formatRelativeTime(epochSec: number): string {
  const diffSec = Math.max(0, Math.floor(Date.now() / 1000 - epochSec));
  if (diffSec < 15) return "Just now";
  if (diffSec < 60) return `${String(diffSec)}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${String(mins)}m ago`;
  return `${String(Math.floor(mins / 60))}h ago`;
}

function verdictSummary(
  verdict: Verdict,
  result: FastPathScanResponse | null,
  deepResult: DeepScanResponse | null,
  deepRunning: boolean,
) {
  const unified: UnifiedVerdict =
    deepResult?.unified_verdict ??
    result?.unified_verdict ??
    (verdict === "BLOCK"
      ? "BLOCKED"
      : verdict === "UNCERTAIN_SLOW_PATH"
        ? "SUSPICIOUS"
        : "VERIFICATION_INCOMPLETE");

  const riskScore100 =
    deepResult?.threat_risk_score ??
    (result ? (result.threat_risk_score ?? Math.round(result.calibrated_prob * 100)) : 0);
  const tierMeta = getRiskTierMeta(riskScore100, { unifiedVerdict: unified });

  if (unified === "BLOCKED") {
    return {
      badge: "PROTECTED · THREAT BLOCKED",
      actionTaken: result?.is_prohibited_internal ? "SSRF Guard Blocked" : "Blocked Before Loading",
      subtitle:
        deepResult?.verdict_reason ??
        result?.verdict_reason ??
        (result?.policy_override === "TENANT_BLOCKLIST"
          ? "Blocked automatically under your organization blocklist policy before connecting."
          : result?.bloom_hit
            ? "Matched known confirmed phishing & malicious link intelligence. Your browser never visited this site."
            : "Detected strong phishing, impersonation, or prohibited internal network indicators — blocked safely."),
      cardClass: "border-rose-200 bg-gradient-to-br from-rose-50/90 via-white to-white",
      badgeClass: "bg-rose-600 text-white",
      accentStroke: tierMeta.accentStroke,
      severityLabel: tierMeta.label,
      isProvisional: false,
      Icon: ShieldAlert,
    };
  }

  if (unified === "SAFE_TO_VISIT") {
    return {
      badge: "SAFE TO VISIT · VERIFIED",
      actionTaken: deepResult ? "Live Checks Passed" : "Workspace Allowlisted",
      subtitle:
        deepResult?.verdict_reason ??
        result?.verdict_reason ??
        "All required live DNS, TLS certificate, domain registration, redirect, and active threat-intel checks passed with low risk.",
      cardClass: "border-emerald-200 bg-gradient-to-br from-emerald-50/90 via-white to-white",
      badgeClass: "bg-emerald-700 text-white",
      accentStroke: tierMeta.accentStroke,
      severityLabel: tierMeta.label,
      isProvisional: false,
      Icon: ShieldCheck,
    };
  }

  if (unified === "SUSPICIOUS") {
    return {
      badge: "SUSPICIOUS · REVIEW ADVISED",
      actionTaken: "Flagged for Review",
      subtitle:
        deepResult?.verdict_reason ??
        result?.verdict_reason ??
        "Mixed or unverified destination signals detected. Treat login prompts cautiously until verified by your security team.",
      cardClass: "border-amber-200 bg-gradient-to-br from-amber-50/90 via-white to-white",
      badgeClass: "bg-amber-500 text-slate-950",
      accentStroke: tierMeta.accentStroke,
      severityLabel: tierMeta.label,
      isProvisional: false,
      Icon: AlertTriangle,
    };
  }

  return {
    badge: deepRunning ? "VERIFYING · DEEP CHECKS RUNNING" : "UNKNOWN · VERIFICATION INCOMPLETE",
    actionTaken: deepRunning ? "Running Live Checks" : "Incomplete Verification",
    subtitle:
      deepResult?.verdict_reason ??
      result?.verdict_reason ??
      "Required live DNS, TLS certificate, domain registration, redirect, or threat-intel verification is incomplete. Missing checks are never treated as proof of safety.",
    cardClass: "border-slate-300 bg-gradient-to-br from-slate-50 via-white to-white",
    badgeClass: "bg-slate-700 text-white",
    accentStroke: tierMeta.accentStroke,
    severityLabel: tierMeta.label,
    isProvisional: true,
    Icon: AlertTriangle,
  };
}

function buildEvidenceDrivers(
  scan: FastPathScanResponse,
  shap: ScanResponsePayload | null,
): Array<{ title: string; detail: string; severity: "high" | "moderate" | "safe" }> {
  const f = scan.lexical_features ?? {};
  const evidence: Array<{ title: string; detail: string; severity: "high" | "moderate" | "safe" }> = [];

  if (scan.is_prohibited_internal) {
    evidence.push({
      title: "Prohibited Internal / Private Address Blocked (SSRF Guard)",
      detail: `Destination ${scan.normalized_host} points to localhost, a private/loopback IP range, or cloud metadata and cannot be probed.`,
      severity: "high",
    });
    return evidence;
  }

  if (scan.verdict === "ALLOW" && scan.trusted_root_domain) {
    evidence.push({
      title: "Verified Platform Domain (Explicit Allowlist)",
      detail: `Matched explicit verified-platform allowlist (${scan.normalized_host}). Live DNS, TLS certificate, RDAP, and threat feeds are audited in Deep Verification below.`,
      severity: "safe",
    });
    if (scan.redirect_unwrapped && scan.wrapper_host) {
      evidence.push({
        title: "Search / Tracking Redirect Unwrapped",
        detail: `Safely unwrapped tracking wrapper from ${scan.wrapper_host} and verified destination ${scan.normalized_host} instead of penalizing encoding parameters.`,
        severity: "safe",
      });
    }
    return evidence;
  }

  if (Number(f.is_ip_host ?? 0) > 0) {
    evidence.push({
      title: "Direct IP Host Instead of Domain Name",
      detail: "Legitimate business services rarely ask users to sign in via raw numeric IP addresses.",
      severity: "high",
    });
  }
  if (Number(f.brand_in_subdomain_or_path ?? 0) > 0) {
    const isHighTier = scan.brand_risk_tier === "high" || !scan.brand_risk_tier;
    evidence.push({
      title: isHighTier
        ? "Brand Impersonation in Subdomain or Domain Name"
        : "Brand Keyword Reference in URL Path",
      detail: isHighTier
        ? "A recognized brand appears in an unverified subdomain or lookalike domain outside the official owner."
        : "A known brand name appears inside the URL path outside an official platform domain.",
      severity: isHighTier ? "high" : "moderate",
    });
  }
  if (Number(f.is_punycode ?? 0) > 0) {
    evidence.push({
      title: "Internationalized Lookalike Domain Encoding",
      detail: "Uses special Punycode characters often employed to spoof trusted websites visually.",
      severity: "high",
    });
  }
  if (Number(f.suspicious_keyword_count ?? 0) > 0) {
    evidence.push({
      title: "Sensitive Account / Verification Phrasing",
      detail: `Contains ${String(Math.round(Number(f.suspicious_keyword_count)))} credential-prompt terms (e.g. login, verify, update).`,
      severity: "moderate",
    });
  }
  if (!scan.trusted_root_domain && (Number(f.hex_encoding_ratio ?? 0) > 0.02 || Number(f.has_at_symbol ?? 0) > 0)) {
    evidence.push({
      title: "Obfuscated URL Encoding or Redirect Pattern",
      detail: "Contains obscured characters commonly used to disguise the final web destination.",
      severity: "moderate",
    });
  }

  if (scan.verdict === "UNCERTAIN_SLOW_PATH" && scan.safeguard_note) {
    evidence.push({
      title: "Unverified TLD — Slow-Path Review",
      detail: scan.safeguard_note,
      severity: "moderate",
    });
    if (scan.redirect_unwrapped && scan.wrapper_host) {
      evidence.push({
        title: "Search / Tracking Redirect Unwrapped",
        detail: `Safely unwrapped tracking wrapper from ${scan.wrapper_host} to inspect destination ${scan.normalized_host}.`,
        severity: "safe",
      });
    }
    return evidence;
  }

  const cleanDriver = shap?.top_shap_contributions[0];
  if (evidence.length === 0 && cleanDriver && scan.verdict !== "ALLOW") {
    evidence.push({
      title: cleanDriver.direction === "malicious" ? "Elevated Structural Pattern" : "Consistent Domain Structure",
      detail:
        cleanDriver.direction === "malicious"
          ? "The overall shape of this web address resembles patterns seen on risky websites."
          : "The overall shape of this web address matches ordinary, well-formed websites.",
      severity: cleanDriver.direction === "malicious" ? "moderate" : "safe",
    });
  }

  if (evidence.length === 0) {
    evidence.push({
      title: "No Lexical Phishing Cues Flagged",
      detail: "No deceptive subdomains, numeric IP hosting, or credential-bait keywords detected in URL structure. Live verification required to confirm transport safety.",
      severity: "safe",
    });
  }

  return evidence.slice(0, 4);
}

interface PrecisionGaugeProps {
  score100: number;
  accentStroke: string;
  severityLabel: string;
}

function PrecisionRadialDial({ score100, accentStroke, severityLabel }: PrecisionGaugeProps) {
  const radius = 58;
  const circumference = Math.PI * radius; // Semi-circle arc (180 degrees)
  const clamped = Math.max(0, Math.min(100, score100));
  const dashOffset = circumference * (1 - clamped / 100);

  return (
    <div className="flex flex-col items-center">
      <div className="relative h-32 w-52">
        <svg viewBox="0 0 140 82" className="h-full w-full overflow-visible" aria-hidden="true">
          <path
            d="M 12 72 A 58 58 0 0 1 128 72"
            fill="none"
            stroke="#e2e8f0"
            strokeWidth="12"
            strokeLinecap="round"
          />
          <path
            d="M 12 72 A 58 58 0 0 1 128 72"
            fill="none"
            stroke={accentStroke}
            strokeWidth="12"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-700"
          />
        </svg>
        <div className="absolute inset-x-0 bottom-2 flex flex-col items-center">
          <div className="flex items-baseline gap-1">
            <span className="font-mono text-4xl font-extrabold text-[#062116] tabular-nums">
              {String(clamped)}
            </span>
            <span className="text-xs font-bold text-slate-400">/ 100</span>
          </div>
          <span
            className="mt-0.5 text-[11px] font-bold uppercase tracking-wider"
            style={{ color: accentStroke }}
          >
            {severityLabel}
          </span>
        </div>
      </div>
    </div>
  );
}

interface CapabilityDialProps {
  percent: number;
  displayValue: string;
  title: string;
  subtitle: string;
  color: string;
}

function CapabilityDial({ percent, displayValue, title, subtitle, color }: CapabilityDialProps) {
  const clamped = Math.max(6, Math.min(100, percent));
  const r = 42;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - clamped / 100);

  return (
    <div className="editorial-card flex flex-col items-center p-6 text-center transition hover:-translate-y-0.5">
      <div className="relative flex h-28 w-28 items-center justify-center">
        <svg className="h-28 w-28 -rotate-90" viewBox="0 0 100 100" aria-hidden="true">
          <circle cx="50" cy="50" r={r} fill="none" stroke="#e2e8f0" strokeWidth="9" />
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={offset}
            className="transition-all duration-700"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center">
          <span className="font-mono text-lg font-extrabold text-[#062116] tabular-nums">
            {displayValue}
          </span>
        </div>
      </div>
      <h3 className="mt-3 text-sm font-bold text-[#062116]">{title}</h3>
      <p className="mt-1 text-xs leading-relaxed text-slate-500">{subtitle}</p>
    </div>
  );
}

const INITIAL_URL =
  PRESET_URLS[1]?.url ?? "http://paypal.verify-account-01.xyz/login/update?session=88412";

export function UrlScannerView({
  overview,
  session,
  externalUrl,
  onConsumedExternalUrl,
  onRateLimitUpdate,
  onOpenAuth,
}: UrlScannerViewProps) {
  const [urlInput, setUrlInput] = useState<string>(INITIAL_URL);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorStatus, setErrorStatus] = useState<{ code: number; detail: string } | null>(null);

  const [fastResult, setFastResult] = useState<FastPathScanResponse | null>(null);
  const [deepResult, setDeepResult] = useState<DeepScanResponse | null>(null);
  const [deepRunning, setDeepRunning] = useState<boolean>(false);
  const [shapInspect, setShapInspect] = useState<ScanResponsePayload | null>(null);
  const [telemetry, setTelemetry] = useState<FastPathTelemetryPayload | null>(null);
  const [policies, setPolicies] = useState<TenantPolicyListResponse | null>(null);

  const [policyHost, setPolicyHost] = useState<string>("");
  const [policyAction, setPolicyAction] = useState<"ALLOW" | "BLOCK">("ALLOW");
  const [ruleStatusMsg, setRuleStatusMsg] = useState<string | null>(null);
  const [feedbackSubmitting, setFeedbackSubmitting] = useState<boolean>(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [historyFilter, setHistoryFilter] = useState<"ALL" | "BLOCK" | "ALLOW">("ALL");
  const [showAllHistory, setShowAllHistory] = useState<boolean>(false);

  const refreshTelemetryAndPolicies = useCallback(async () => {
    if (!session) {
      setTelemetry(null);
      setPolicies(null);
      return;
    }
    const headers = { Authorization: `Bearer ${session.access_token}` };
    try {
      const [telRes, polRes] = await Promise.all([
        fetchViaControlPlane("/api/v1/telemetry/fastpath", "/v1/telemetry/fastpath?limit=10", {
          headers,
        }),
        fetchViaControlPlane("/api/v1/policy/lists", "/v1/policy/lists", { headers }),
      ]);
      if (telRes.ok) {
        const telData = (await telRes.json()) as FastPathTelemetryPayload;
        setTelemetry(telData);
      }
      if (polRes.ok) {
        const polData = (await polRes.json()) as TenantPolicyListResponse;
        setPolicies(polData);
      }
    } catch {
      // Ignore transient poll glitches
    }
  }, [session]);

  const runScan = useCallback(
    async (targetUrl: string) => {
      const rawTrimmed = targetUrl.trim();
      if (!rawTrimmed) return;
      const trimmed = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(rawTrimmed)
        ? rawTrimmed
        : `https://${rawTrimmed.replace(/^\/+/, "")}`;
      setLoading(true);
      setDeepResult(null);
      setShapInspect(null);
      setErrorStatus(null);
      setFeedbackMsg(null);
      try {
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (session?.access_token) {
          headers.Authorization = `Bearer ${session.access_token}`;
        }

        const fpPromise = fetchViaControlPlane("/api/v1/scans/check", "/v1/scan", {
          method: "POST",
          headers,
          body: JSON.stringify({
            url: trimmed,
            uncertain_band_source: "recommended",
            include_features: true,
          }),
        });
        const shapPromise = fetch("/api/v1/scan", {
          method: "POST",
          headers,
          body: JSON.stringify({ url: trimmed, uncertain_band_source: "recommended" }),
        }).catch(() => null);

        const fpRes = await fpPromise;
        const remHeader = fpRes.headers.get("X-RateLimit-Remaining");
        if (remHeader !== null) {
          onRateLimitUpdate(Number(remHeader));
        }
        if (!fpRes.ok) {
          const errJson = (await fpRes.json().catch(() => ({}))) as { detail?: string };
          setErrorStatus({
            code: fpRes.status,
            detail:
              fpRes.status === 401
                ? "Please sign in to inspect website links inside your workspace."
                : fpRes.status === 403
                  ? "Your current role (Read-Only Viewer) does not allow running new scans."
                  : (errJson.detail ?? "Unable to check this URL. Verify the address format."),
          });
          setFastResult(null);
          return;
        }
        const fpData = (await fpRes.json()) as FastPathScanResponse;
        setFastResult(fpData);
        setPolicyHost(fpData.normalized_host);

        let sData: ScanResponsePayload | null = null;
        const shapRes = await shapPromise;
        if (shapRes && shapRes.ok) {
          sData = (await shapRes.json()) as ScanResponsePayload;
          setShapInspect(sData);
        }

        if (session?.access_token) {
          const unifiedVerdict: UnifiedVerdict =
            fpData.unified_verdict ??
            (fpData.verdict === "BLOCK"
              ? "BLOCKED"
              : fpData.verdict === "UNCERTAIN_SLOW_PATH"
                ? "SUSPICIOUS"
                : "VERIFICATION_INCOMPLETE");
          const schemaVerdict =
            unifiedVerdict === "BLOCKED"
              ? fpData.calibrated_prob >= 0.9 || fpData.brand_risk_tier === "high"
                ? "PHISHING"
                : "MALICIOUS"
              : unifiedVerdict === "SUSPICIOUS"
                ? "SUSPICIOUS"
                : unifiedVerdict === "SAFE_TO_VISIT"
                  ? "BENIGN"
                  : "UNKNOWN";
          const risk100 = fpData.threat_risk_score ?? Math.round(fpData.calibrated_prob * 100);
          const tierMeta = getRiskTierMeta(risk100, { unifiedVerdict });
          const topFeatures = (sData?.top_shap_contributions ?? []).slice(0, 8).map((item) => ({
            feature: item.feature,
            label: item.description || item.feature,
            value: item.value,
            contribution: item.shap_value,
            direction: item.direction === "malicious" ? "raises_risk" : "lowers_risk",
          }));
          const recommendedAction =
            unifiedVerdict === "BLOCKED"
              ? "BLOCK_AND_QUARANTINE"
              : unifiedVerdict === "SUSPICIOUS"
                ? "SOC_ANALYST_TRIAGE"
                : unifiedVerdict === "SAFE_TO_VISIT"
                  ? "ALLOW_AND_MONITOR"
                  : "AWAITING_DEEP_VERIFICATION";
          const liveEvent = {
            schema_version: "1.0.0",
            event_id:
              typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
                ? crypto.randomUUID()
                : fpData.scan_id,
            tenant_id: fpData.tenant_id,
            url_hash: fpData.url_hash,
            occurred_at: new Date().toISOString(),
            trace_id: fpData.trace_id,
            scan_id: fpData.scan_id,
            raw_url: sanitizeUrlForPublish(fpData.normalized_url),
            normalized_host: fpData.normalized_host,
            verdict: schemaVerdict,
            risk_score: Number((risk100 / 100).toFixed(6)),
            scan_stage: "FINAL",
            lexical_features: fpData.lexical_features ?? {},
            enrichment_data: {
              stage: "FAST_PATH",
              cache_tier: fpData.cache_tier,
              unified_verdict: unifiedVerdict,
              risk_tier_label: tierMeta.label,
              threat_risk_score: risk100,
              verdict_reason:
                fpData.verdict_reason ??
                sData?.verdict_reason ??
                fpData.safeguard_note ??
                "Fast lexical screening completed; awaiting live deep verification.",
              evidence_confidence: fpData.evidence_confidence ?? sData?.evidence_confidence ?? null,
              verification_coverage: fpData.verification_coverage ?? sData?.verification_coverage ?? 20,
              confidence_explanation:
                fpData.confidence_explanation ?? sData?.confidence_explanation ?? null,
              trusted_root_domain: Boolean(fpData.trusted_root_domain),
              brand_risk_tier: fpData.brand_risk_tier ?? "none",
              redirect_unwrapped: Boolean(fpData.redirect_unwrapped),
              wrapper_host: fpData.wrapper_host ?? null,
              is_prohibited_internal: Boolean(fpData.is_prohibited_internal),
              policy_override: fpData.policy_override ?? null,
              recommended_action: recommendedAction,
              latency_ms: fpData.latency_ms?.total ?? null,
              detection_layers: (sData?.detection_layers ?? []).slice(0, 12),
            },
            shap_explanation: {
              top_features: topFeatures,
              base_value: sData?.shap_base_value ?? null,
              model_version: String(fpData.model_version ?? "1.0.0"),
            },
            screenshot_s3_key: null,
            matched_brand: null,
          };
          void fetch("/realtime/api/v1/publish", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${session.access_token}`,
            },
            body: JSON.stringify(liveEvent),
          }).catch(() => {});
        }
        void refreshTelemetryAndPolicies();
      } catch {
        setErrorStatus({
          code: 503,
          detail: "Protection engine is temporarily unreachable. Please retry in a moment.",
        });
      } finally {
        setLoading(false);
      }
    },
    [onRateLimitUpdate, refreshTelemetryAndPolicies, session?.access_token],
  );

  const didInitRef = useRef<boolean>(false);

  useEffect(() => {
    if (externalUrl && externalUrl.trim()) {
      didInitRef.current = true;
      setUrlInput(externalUrl.trim());
      if (session && session.principal.scopes.includes("scan:write")) {
        void runScan(externalUrl.trim());
      }
      onConsumedExternalUrl?.();
      return;
    }
    if (didInitRef.current) return;
    didInitRef.current = true;
    void refreshTelemetryAndPolicies();
    if (session && session.principal.scopes.includes("scan:write")) {
      void runScan(INITIAL_URL);
    }
  }, [externalUrl, onConsumedExternalUrl, refreshTelemetryAndPolicies, runScan, session]);

  const handleDeepAnalysisComplete = useCallback(
    (deep: DeepScanResponse) => {
      setDeepResult(deep);
      if (!session?.access_token || !fastResult || deep.deep_pending) return;

      const unifiedVerdict: UnifiedVerdict =
        deep.unified_verdict ??
        (deep.final_verdict === "PHISHING" || deep.final_verdict === "MALICIOUS"
          ? "BLOCKED"
          : deep.final_verdict === "SUSPICIOUS"
            ? "SUSPICIOUS"
            : "VERIFICATION_INCOMPLETE");
      const risk100 = deep.threat_risk_score ?? Math.round((deep.final_risk_score ?? 0) * 100);
      const tierMeta = getRiskTierMeta(risk100, { unifiedVerdict });
      const matchingShap =
        shapInspect && shapInspect.url_hash === fastResult.url_hash ? shapInspect : null;
      const topFeatures = (matchingShap?.top_shap_contributions ?? []).slice(0, 8).map((item) => ({
        feature: item.feature,
        label: item.description || item.feature,
        value: item.value,
        contribution: item.shap_value,
        direction: item.direction === "malicious" ? "raises_risk" : "lowers_risk",
      }));
      const recommendedAction =
        unifiedVerdict === "BLOCKED"
          ? "BLOCK_AND_QUARANTINE"
          : unifiedVerdict === "SUSPICIOUS"
            ? "SOC_ANALYST_TRIAGE"
            : unifiedVerdict === "SAFE_TO_VISIT"
              ? "ALLOW_AND_MONITOR"
              : "VERIFY_EXTERNAL_CHECKS";

      const upgradedEvent = {
        schema_version: "1.0.0",
        event_id:
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `${fastResult.scan_id}-deep`,
        tenant_id: fastResult.tenant_id,
        url_hash: fastResult.url_hash,
        occurred_at: new Date().toISOString(),
        trace_id: fastResult.trace_id,
        scan_id: fastResult.scan_id,
        raw_url: sanitizeUrlForPublish(deep.normalized_url ?? fastResult.normalized_url),
        normalized_host: deep.host || fastResult.normalized_host,
        verdict: deep.final_verdict,
        risk_score: Number((risk100 / 100).toFixed(6)),
        scan_stage: "FINAL",
        lexical_features: fastResult.lexical_features ?? {},
        enrichment_data: {
          stage: "DEEP_ANALYSIS",
          cache_tier: fastResult.cache_tier,
          unified_verdict: unifiedVerdict,
          risk_tier_label: tierMeta.label,
          threat_risk_score: risk100,
          model_probability: deep.model_probability ?? fastResult.calibrated_prob,
          verdict_reason: deep.verdict_reason ?? deep.score_diff?.why_changed ?? "",
          evidence_confidence: deep.evidence_confidence ?? deep.detection_confidence ?? null,
          verification_coverage: deep.verification_coverage ?? null,
          confidence_explanation: deep.confidence_explanation ?? null,
          infra_checks_completed: deep.infra_checks_completed ?? null,
          infra_checks_total: deep.infra_checks_total ?? 4,
          threat_feeds_checked: deep.threat_feeds_checked ?? null,
          threat_feeds_total: deep.threat_feeds_total ?? null,
          threat_feeds_pct: deep.threat_feeds_pct ?? null,
          checks: deep.checks ?? null,
          dns: deep.enrichment?.dns ?? null,
          tls: deep.enrichment?.tls ?? null,
          whois: deep.enrichment?.whois ?? null,
          redirects: deep.enrichment?.redirects ?? null,
          threat_intel_providers: (deep.threat_intel?.providers ?? []).slice(0, 10),
          signals: (deep.enrichment?.signals ?? []).slice(0, 12),
          score_diff: deep.score_diff ?? null,
          trusted_root_domain: Boolean(fastResult.trusted_root_domain),
          brand_risk_tier: fastResult.brand_risk_tier ?? "none",
          redirect_unwrapped: Boolean(deep.redirect_unwrapped ?? fastResult.redirect_unwrapped),
          wrapper_host: deep.wrapper_host ?? fastResult.wrapper_host ?? null,
          is_prohibited_internal: Boolean(deep.is_prohibited_internal ?? fastResult.is_prohibited_internal),
          recommended_action: recommendedAction,
          latency_ms: deep.analysis_ms ?? null,
          detection_layers: (
            deep.detection_layers ??
            matchingShap?.detection_layers ??
            []
          ).slice(0, 12),
        },
        shap_explanation: {
          top_features: topFeatures,
          base_value: matchingShap?.shap_base_value ?? null,
          model_version: String(deep.model_version ?? fastResult.model_version ?? "1.0.0"),
        },
        screenshot_s3_key: null,
        matched_brand: null,
      };
      void fetch("/realtime/api/v1/publish", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify(upgradedEvent),
      }).catch(() => {});
    },
    [fastResult, session?.access_token, shapInspect],
  );

  const handleSavePolicy = async (hostToSave: string, action: "ALLOW" | "BLOCK") => {
    if (!session || !hostToSave.trim()) return;
    setRuleStatusMsg(null);
    const resp = await fetchViaControlPlane("/api/v1/policy/lists", "/v1/policy/lists", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({
        target_type: "host",
        target_value: hostToSave.trim(),
        action,
      }),
    });
    if (!resp.ok) {
      setRuleStatusMsg("Your role does not allow updating organization domain rules.");
      return;
    }
    setRuleStatusMsg(
      action === "ALLOW"
        ? `Added ${hostToSave.trim()} to your trusted domain list.`
        : `Blocked ${hostToSave.trim()} across your organization.`,
    );
    await refreshTelemetryAndPolicies();
    if (session.principal.scopes.includes("scan:write")) {
      void runScan(urlInput);
    }
  };

  const handleDeletePolicy = async (fieldKey: string) => {
    if (!session) return;
    await fetchViaControlPlane(
      `/api/v1/policy/lists/${encodeURIComponent(fieldKey)}`,
      `/v1/policy/lists/${encodeURIComponent(fieldKey)}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${session.access_token}` },
      },
    );
    await refreshTelemetryAndPolicies();
    if (session.principal.scopes.includes("scan:write")) {
      void runScan(urlInput);
    }
  };

  const handleFeedback = async (trueLabel: "BENIGN" | "PHISHING" | "MALICIOUS") => {
    if (!session || !fastResult) return;
    setFeedbackSubmitting(true);
    setFeedbackMsg(null);
    try {
      const resp = await fetch("/gateway/api/v1/feedback", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify({
          scan_id: fastResult.scan_id,
          true_label: trueLabel,
          notes: `Analyst verification for ${fastResult.normalized_host}`,
        }),
      });
      if (!resp.ok) {
        setFeedbackMsg("Your current account role cannot submit analyst verdict updates.");
        return;
      }
      setFeedbackMsg(`Saved confirmation (${trueLabel}) to your organization security record.`);
    } catch {
      setFeedbackMsg("Unable to record feedback right now.");
    } finally {
      setFeedbackSubmitting(false);
    }
  };

  const activeVerdict: Verdict = fastResult?.verdict ?? "UNCERTAIN_SLOW_PATH";
  const vInfo = verdictSummary(activeVerdict, fastResult, deepResult, deepRunning);
  const VerdictIcon = vInfo.Icon;
  const riskScore100 = deepResult?.threat_risk_score ?? (fastResult ? (fastResult.threat_risk_score ?? Math.round(fastResult.calibrated_prob * 100)) : 0);
  const evidenceConfidence100 = deepResult?.evidence_confidence ?? deepResult?.detection_confidence ?? fastResult?.evidence_confidence ?? null;
  const verificationCoverage100 = deepResult?.verification_coverage ?? fastResult?.verification_coverage ?? null;
  const evidenceDrivers = fastResult ? buildEvidenceDrivers(fastResult, shapInspect) : [];
  const fMap = fastResult?.lexical_features ?? {};

  const prAuc = (overview.evaluation_report.metrics.lightgbm_calibrated?.unweighted.pr_auc ?? 0.9888) * 100;
  const catchTarget = overview.evaluation_report.thresholds.target_allow_recall * 100;
  const realSpeedP99 =
    telemetry && telemetry.latency_ms.p99 > 0 ? telemetry.latency_ms.p99 : 8.3;

  return (
    <div className="space-y-8">
      {/* 1. LUXURY ENTERPRISE HERO */}
      <section className="emerald-hero p-6 sm:p-8">
        <div className="pointer-events-none absolute -left-24 -top-24 h-72 w-72 rounded-full bg-emerald-400/20 blur-3xl" />
        <div className="pointer-events-none absolute -right-20 bottom-0 h-64 w-64 rounded-full bg-[#e5c97b]/15 blur-3xl" />

        <div className="relative grid grid-cols-1 items-center gap-8 lg:grid-cols-12">
          <div className="space-y-5 lg:col-span-7">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="luxury-gold-badge">
                <Sparkles className="h-3 w-3 text-[#9a7322]" />
                Real-Time Business Threat Intelligence
              </span>
              <button
                type="button"
                onClick={onOpenAuth}
                className="inline-flex items-center gap-1.5 rounded-full border border-white/20 bg-black/25 px-3 py-1 text-xs font-medium text-emerald-100 hover:bg-black/40"
              >
                <Lock className="h-3 w-3 text-[#e5c97b]" />
                <span>
                  {session
                    ? `${session.principal.tenant_name ?? session.principal.tenant_slug}`
                    : "Sign In to Workspace"}
                </span>
              </button>
            </div>

            <h1 className="text-3xl font-extrabold leading-tight tracking-tight text-white sm:text-4xl">
              Inspect Any Link Before Your Team Clicks.
            </h1>
            <p className="max-w-xl text-sm leading-relaxed text-emerald-100/85 sm:text-base">
              Paste a website address from an email, invoice, or message. GuardURL inspects the
              destination in milliseconds without ever loading the risky page.
            </p>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runScan(urlInput);
              }}
              className="flex flex-col gap-2 rounded-2xl bg-white p-2 shadow-2xl sm:flex-row sm:items-center"
            >
              <input
                type="text"
                value={urlInput}
                onChange={(e) => {
                  setUrlInput(e.target.value);
                }}
                placeholder="Paste any website URL to check (e.g. https://...)"
                aria-label="Website URL to scan"
                className="flex-1 bg-transparent px-3 py-2.5 font-mono text-sm text-slate-900 placeholder-slate-400 outline-none"
              />
              <button
                type="submit"
                disabled={loading || !urlInput.trim()}
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#062116] via-[#0d442b] to-[#146c43] px-6 py-3 text-sm font-bold text-white shadow-md transition hover:brightness-110 disabled:opacity-50"
              >
                <ShieldCheck className="h-4 w-4 text-[#e5c97b]" />
                <span>{loading ? "Scanning..." : "Scan Link"}</span>
                <ArrowRight className="h-4 w-4" />
              </button>
            </form>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-emerald-200/80">Sample links:</span>
              {PRESET_URLS.map((preset) => {
                const selected = urlInput.trim() === preset.url;
                return (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => {
                      setUrlInput(preset.url);
                      void runScan(preset.url);
                    }}
                    className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                      selected
                        ? "border-[#e5c97b] bg-[#e5c97b]/20 text-white"
                        : "border-white/20 bg-white/10 text-emerald-50 hover:bg-white/20"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-5">
            <ThreatCinemaStudio
              latestScan={fastResult}
              tenantSlug={session?.principal.tenant_name ?? session?.principal.tenant_slug ?? "Guest"}
              role={session?.principal.role ?? "GUEST"}
            />
          </div>
        </div>
      </section>

      {/* Clean Permission or Error Banner */}
      {errorStatus && (
        <div className="editorial-card border-rose-200 bg-rose-50 p-5 text-rose-950">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <ShieldAlert className="h-6 w-6 shrink-0 text-rose-600" />
              <div>
                <div className="text-sm font-bold">Action Unavailable</div>
                <p className="text-xs text-rose-800">{errorStatus.detail}</p>
              </div>
            </div>
            {(errorStatus.code === 401 || errorStatus.code === 403) && (
              <button
                type="button"
                onClick={onOpenAuth}
                className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white hover:brightness-110"
              >
                Switch Account / Sign In
              </button>
            )}
          </div>
        </div>
      )}

      {/* 2. COMPETITOR-GRADE THREAT INTELLIGENCE DOSSIER (NO AUTOFILL BARS!) */}
      {fastResult && (
        <section className={`editorial-card border p-6 sm:p-7 ${vInfo.cardClass}`}>
          <div className="grid grid-cols-1 gap-7 lg:grid-cols-12">
            {/* Left Verdict + Evidence Drivers */}
            <div className="space-y-4 lg:col-span-7">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-3.5 py-1 text-xs font-bold ${vInfo.badgeClass}`}
                >
                  <VerdictIcon className="h-3.5 w-3.5" />
                  {vInfo.badge}
                </span>
                <span className="rounded-full bg-white px-3 py-1 text-xs font-semibold text-slate-700 shadow-xs">
                  {vInfo.actionTaken}
                </span>
                <span className="rounded-full bg-white px-3 py-1 font-mono text-xs font-semibold text-slate-600 shadow-xs">
                  {(fastResult.control_plane_ms ?? fastResult.latency_ms.total).toFixed(1)} ms
                </span>
                {fastResult.redirect_unwrapped && fastResult.wrapper_host && (
                  <span
                    data-testid="redirect-unwrapped-badge"
                    className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-bold text-indigo-900 shadow-xs"
                  >
                    Redirect Unwrapped: {fastResult.wrapper_host} -&gt; {fastResult.normalized_host}
                  </span>
                )}
              </div>

              <div>
                <div className="font-mono text-lg font-extrabold text-[#062116]">
                  {fastResult.normalized_host}
                </div>
                <p className="mt-1 text-sm text-slate-700">{vInfo.subtitle}</p>
              </div>

              {/* Real Evidence Breakdown */}
              <div className="space-y-2">
                <div className="text-xs font-bold uppercase tracking-wider text-slate-500">
                  Detected Indicators
                </div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {evidenceDrivers.map((ev) => (
                    <div
                      key={ev.title}
                      className="rounded-2xl border border-slate-200/80 bg-white/95 p-3 text-xs shadow-2xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-[#062116]">{ev.title}</span>
                        <span
                          className={`shrink-0 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                            ev.severity === "high"
                              ? "bg-rose-100 text-rose-800"
                              : ev.severity === "moderate"
                                ? "bg-amber-100 text-amber-800"
                                : "bg-emerald-100 text-emerald-800"
                          }`}
                        >
                          {ev.severity === "high"
                            ? "High Risk"
                            : ev.severity === "moderate"
                              ? "Warning"
                              : "Verified"}
                        </span>
                      </div>
                      <p className="mt-1 leading-relaxed text-slate-600">{ev.detail}</p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Workspace Actions & Analyst Feedback */}
              {session && (
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/70 pt-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        void handleSavePolicy(fastResult.normalized_host, "ALLOW");
                      }}
                      className="rounded-xl border border-emerald-300 bg-white px-3 py-1.5 text-xs font-bold text-emerald-800 hover:bg-emerald-50"
                    >
                      Trust Domain
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        void handleSavePolicy(fastResult.normalized_host, "BLOCK");
                      }}
                      className="rounded-xl border border-rose-300 bg-white px-3 py-1.5 text-xs font-bold text-rose-800 hover:bg-rose-50"
                    >
                      Block Domain
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-semibold text-slate-500">Review:</span>
                    <button
                      type="button"
                      disabled={feedbackSubmitting}
                      onClick={() => {
                        void handleFeedback("BENIGN");
                      }}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-emerald-50 disabled:opacity-50"
                    >
                      Mark Safe
                    </button>
                    <button
                      type="button"
                      disabled={feedbackSubmitting}
                      onClick={() => {
                        void handleFeedback("PHISHING");
                      }}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-rose-50 disabled:opacity-50"
                    >
                      Confirm Phishing
                    </button>
                    <button
                      type="button"
                      disabled={feedbackSubmitting}
                      onClick={() => {
                        void handleFeedback("MALICIOUS");
                      }}
                      className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-700 hover:bg-amber-50 disabled:opacity-50"
                    >
                      Confirm Malware
                    </button>
                  </div>
                </div>
              )}
              {feedbackMsg && (
                <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-900">
                  {feedbackMsg}
                </div>
              )}
            </div>

            {/* Right Column: Precision Radial Dial + Structural Telemetry */}
            <div className="luxury-vault-card flex flex-col justify-between p-5 lg:col-span-5">
              <div>
                <div className="text-center text-xs font-bold uppercase tracking-wider text-slate-500">
                  Threat Risk Index
                </div>
                <PrecisionRadialDial
                  score100={riskScore100}
                  accentStroke={vInfo.accentStroke}
                  severityLabel={vInfo.severityLabel}
                />
                {vInfo.isProvisional && (
                  <p className="mt-1.5 text-center text-[11px] font-medium text-slate-600">
                    Preliminary score until required live checks &amp; threat feeds respond.
                  </p>
                )}
              </div>

              <div className="mt-4 grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2">
                {(() => {
                  const connInfo = deriveConnectionType(
                    fastResult.normalized_url,
                    deepResult?.enrichment?.tls,
                  );
                  const connTextClass =
                    connInfo.tone === "danger"
                      ? "text-rose-700"
                      : connInfo.tone === "warn"
                        ? "text-amber-700"
                        : connInfo.tone === "safe"
                          ? "text-emerald-800"
                          : "text-slate-700";
                  return (
                    <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                      <div className="text-[10px] font-semibold text-slate-400">Connection Type</div>
                      <div className={`mt-0.5 break-words font-bold ${connTextClass}`}>
                        {connInfo.label}
                      </div>
                    </div>
                  );
                })()}
                <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                  <div className="text-[10px] font-semibold text-slate-400">Subdomain Levels</div>
                  <div className="mt-0.5 break-words font-bold text-[#062116]">
                    {(() => {
                      const levels = Math.round(Number(fMap.subdomain_depth ?? 0));
                      return `${String(levels)} ${levels === 1 ? "level" : "levels"}`;
                    })()}
                  </div>
                </div>
                <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                  <div className="text-[10px] font-semibold text-slate-400">Link Length</div>
                  <div className="mt-0.5 break-words font-bold text-[#062116]">
                    {String(Math.round(Number(fMap.url_length ?? fastResult.normalized_url.length)))} chars
                  </div>
                </div>
                <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                  <div className="text-[10px] font-semibold text-slate-400">Domain Encoding</div>
                  <div className="mt-0.5 break-words font-bold text-[#062116]">
                    {Number(fMap.is_punycode ?? 0) > 0 ? "Lookalike Punycode" : "Standard ASCII"}
                  </div>
                </div>
                <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                  <div className="text-[10px] font-semibold text-slate-400">Evidence Confidence</div>
                  <div className="mt-0.5 break-words font-bold text-[#062116]">
                    {evidenceConfidence100 !== null ? `${String(evidenceConfidence100)}%` : "N/A"}
                  </div>
                </div>
                <div className="min-w-0 rounded-xl border border-slate-200/80 bg-white p-2.5">
                  <div className="text-[10px] font-semibold text-slate-400">Check Coverage</div>
                  <div className="mt-0.5 break-words font-bold text-[#062116]">
                    {verificationCoverage100 !== null ? `${String(verificationCoverage100)}%` : "N/A"}
                  </div>
                  {deepResult &&
                    typeof deepResult.infra_checks_completed === "number" &&
                    typeof deepResult.threat_feeds_checked === "number" && (
                      <div className="mt-0.5 text-[10px] font-medium text-slate-500">
                        Infra {String(deepResult.infra_checks_completed)}/{String(deepResult.infra_checks_total ?? 4)} · Feeds{" "}
                        {String(deepResult.threat_feeds_checked)}/{String(deepResult.threat_feeds_total ?? 6)} (
                        {String(deepResult.threat_feeds_pct ?? 0)}%)
                      </div>
                    )}
                </div>
              </div>
            </div>
          </div>
        </section>
      )}

      {fastResult && (
        <DeepAnalysisPanel
          key={fastResult.normalized_url}
          url={fastResult.normalized_url}
          quickScore={fastResult.calibrated_prob}
          accessToken={session?.access_token}
          autoRun={Boolean(session?.access_token && session.principal.role !== "VIEWER")}
          onStatusChange={setDeepRunning}
          onAnalysisComplete={handleDeepAnalysisComplete}
        />
      )}

      {/* 3. CORE PLATFORM CAPABILITIES */}
      <section className="editorial-card p-6 sm:p-8">
        <div className="text-center">
          <span className="text-xs font-bold uppercase tracking-widest text-emerald-700">
            Enterprise Protection Standards
          </span>
          <h2 className="mt-1 text-2xl font-extrabold text-[#062116]">
            Built for Accuracy Without Slowing Down Your Team
          </h2>
        </div>

        <div className="mt-7 grid grid-cols-2 gap-6 sm:grid-cols-4">
          {[
            {
              icon: Zap,
              title: "Instant Scoring",
              desc: "Links are verified in milliseconds before pages ever begin to load.",
              ring: "border-emerald-200 bg-emerald-50 text-emerald-700",
            },
            {
              icon: EyeOff,
              title: "Isolated Inspection",
              desc: "Analyzes website structure safely without executing malicious scripts.",
              ring: "border-lime-200 bg-lime-50 text-lime-700",
            },
            {
              icon: Lock,
              title: "Private by Design",
              desc: "Automatically masks URL passwords and private query secrets.",
              ring: "border-teal-200 bg-teal-50 text-teal-700",
            },
            {
              icon: Shield,
              title: "Workspace Rules",
              desc: "Custom allowlists and blocklists apply exclusively to your organization.",
              ring: "border-[#c9a24d]/50 bg-[#faf6eb] text-[#7a5b14]",
            },
          ].map((adv) => {
            const AdvIcon = adv.icon;
            return (
              <div key={adv.title} className="flex flex-col items-center text-center">
                <div
                  className={`flex h-16 w-16 items-center justify-center rounded-full border-2 shadow-xs ${adv.ring}`}
                >
                  <AdvIcon className="h-7 w-7" />
                </div>
                <h3 className="mt-3 text-sm font-bold text-[#062116]">{adv.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-slate-500">{adv.desc}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* 4. VERIFIED PERFORMANCE GAUGES */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-2 px-1">
          <div>
            <span className="text-xs font-bold uppercase tracking-widest text-emerald-700">
              Verified Detection Metrics
            </span>
            <h2 className="text-2xl font-extrabold text-[#062116]">
              Proven Catch Rate &amp; Real-Time Response
            </h2>
          </div>
          <span className="text-xs text-slate-500">
            Measured across 17,661 independent test domains &amp; live requests
          </span>
        </div>

        <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
          <CapabilityDial
            percent={prAuc}
            displayValue={`${prAuc.toFixed(1)}%`}
            title="Threat Precision Score"
            subtitle="Separates real phishing and malware links from legitimate traffic reliably."
            color="#059669"
          />
          <CapabilityDial
            percent={catchTarget}
            displayValue={`${catchTarget.toFixed(0)}%`}
            title="Threat Catch Target"
            subtitle="Calibrated operating point engineered to stop active attacks early."
            color="#10b981"
          />
          <CapabilityDial
            percent={Math.max(18, Math.min(96, 100 - (Math.min(realSpeedP99, 25) / 25) * 60))}
            displayValue={`${realSpeedP99.toFixed(1)} ms`}
            title="Response Speed (P99)"
            subtitle="Evaluates safety signals instantaneously with negligible browsing delay."
            color="#c9a24d"
          />
          <CapabilityDial
            percent={92}
            displayValue="25 Signals"
            title="Structural Deep Checks"
            subtitle="Inspects domain reputation, brand impersonation, encoding tricks, and host traits."
            color="#062116"
          />
        </div>
      </section>

      {/* 5. ORGANIZATION DOMAIN RULES & LIVE SCAN LEDGER */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Domain Rules */}
        <div className="editorial-card p-6 lg:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-2 text-base font-bold text-[#062116]">
                <Globe className="h-4 w-4 text-emerald-700" />
                <span>Organization Allow &amp; Block List</span>
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Override automated scoring for trusted partners or blocked sites.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                void refreshTelemetryAndPolicies();
              }}
              className="rounded-xl border border-slate-200 p-2 text-slate-500 hover:text-[#062116]"
              aria-label="Refresh organization rules"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="mt-4 flex flex-wrap gap-2">
            <input
              type="text"
              value={policyHost}
              onChange={(e) => setPolicyHost(e.target.value)}
              placeholder="domain.example.com"
              className="min-w-[160px] flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs outline-none focus:border-emerald-600"
            />
            <select
              value={policyAction}
              onChange={(e) => setPolicyAction(e.target.value as "ALLOW" | "BLOCK")}
              className="rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-2 text-xs font-bold"
            >
              <option value="ALLOW">Trust</option>
              <option value="BLOCK">Block</option>
            </select>
            <button
              type="button"
              onClick={() => {
                void handleSavePolicy(policyHost, policyAction);
              }}
              className="inline-flex items-center gap-1 rounded-xl bg-[#062116] px-3.5 py-2 text-xs font-bold text-[#e5c97b] hover:brightness-110"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Save</span>
            </button>
          </div>

          {ruleStatusMsg && (
            <div className="mt-3 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs font-semibold text-emerald-900">
              {ruleStatusMsg}
            </div>
          )}

          <div className="mt-4 space-y-2 max-h-56 overflow-y-auto">
            {(policies?.entries ?? []).length === 0 ? (
              <div className="rounded-2xl border border-dashed border-slate-200 p-4 text-center text-xs text-slate-500">
                No custom domain rules configured for this workspace yet.
              </div>
            ) : (
              policies?.entries.map((entry) => (
                <div
                  key={entry.field}
                  className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2 truncate">
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                        entry.action === "ALLOW"
                          ? "bg-emerald-100 text-emerald-800"
                          : "bg-rose-100 text-rose-800"
                      }`}
                    >
                      {entry.action === "ALLOW" ? "TRUSTED" : "BLOCKED"}
                    </span>
                    <span className="truncate font-mono text-slate-800">
                      {entry.field.replace(/^host:/, "")}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      void handleDeletePolicy(entry.field);
                    }}
                    className="rounded-lg p-1 text-slate-400 hover:bg-rose-50 hover:text-rose-600"
                    aria-label="Remove rule"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Live Scan Ledger */}
        <div className="editorial-card p-6 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="flex items-center gap-2 text-base font-bold text-[#062116]">
                <Activity className="h-4 w-4 text-emerald-700" />
                <span>Recent Organization Link Checks</span>
              </h3>
              <p className="mt-0.5 text-xs text-slate-500">
                Recent website inspections isolated to your active workspace.
              </p>
            </div>
            <div className="flex items-center gap-1 rounded-xl border border-slate-200 bg-slate-50 p-0.5 text-[11px]">
              {(
                [
                  { id: "ALL", label: "All" },
                  { id: "BLOCK", label: "Blocked" },
                  { id: "ALLOW", label: "Safe" },
                ] as const
              ).map((flt) => (
                <button
                  key={flt.id}
                  type="button"
                  onClick={() => setHistoryFilter(flt.id)}
                  className={`rounded-lg px-2.5 py-1 font-semibold transition ${
                    historyFilter === flt.id
                      ? "bg-[#062116] text-white"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  {flt.label}
                </button>
              ))}
            </div>
          </div>

          {(() => {
            const allRows = telemetry?.recent_events ?? [];
            const filteredRows =
              historyFilter === "ALL"
                ? allRows
                : allRows.filter((r) => r.verdict === historyFilter);
            const visibleRows = showAllHistory ? filteredRows : filteredRows.slice(0, 6);

            return (
              <>
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 text-[11px] font-bold uppercase text-slate-400">
                        <th className="py-2 pr-3">Website</th>
                        <th className="py-2 px-3">Result</th>
                        <th className="py-2 px-3">Risk Score</th>
                        <th className="py-2 px-3">Checked</th>
                        <th className="py-2 pl-3 text-right">Speed</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {visibleRows.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="py-8 text-center text-slate-400">
                            {allRows.length === 0
                              ? "Scan a URL above to see live workspace history."
                              : "No matching checks in this filter yet."}
                          </td>
                        </tr>
                      ) : (
                        visibleRows.map((row) => (
                          <tr key={row.scan_id} className="hover:bg-slate-50/75">
                            <td className="max-w-[210px] truncate py-2.5 pr-3 font-mono font-medium text-[#062116]">
                              {row.normalized_host}
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                                  row.verdict === "ALLOW"
                                    ? "bg-emerald-100 text-emerald-800"
                                    : row.verdict === "BLOCK"
                                      ? "bg-rose-100 text-rose-800"
                                      : "bg-amber-100 text-amber-800"
                                }`}
                              >
                                {row.verdict === "ALLOW"
                                  ? "SAFE"
                                  : row.verdict === "BLOCK"
                                    ? "BLOCKED"
                                    : "REVIEW"}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-700">
                              {String(Math.round(row.calibrated_prob * 100))} / 100
                            </td>
                            <td className="py-2.5 px-3 text-slate-500">
                              {formatRelativeTime(row.timestamp_epoch)}
                            </td>
                            <td className="py-2.5 pl-3 text-right font-mono text-slate-500">
                              {row.latency_ms.toFixed(1)} ms
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
                {filteredRows.length > 6 && (
                  <div className="mt-3 flex justify-end">
                    <button
                      type="button"
                      onClick={() => setShowAllHistory((s) => !s)}
                      className="text-xs font-semibold text-emerald-700 hover:underline"
                    >
                      {showAllHistory
                        ? "Show fewer checks"
                        : `Show all (${String(filteredRows.length)})`}
                    </button>
                  </div>
                )}
              </>
            );
          })()}
        </div>
      </section>
    </div>
  );
}
