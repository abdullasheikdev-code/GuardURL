"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Globe2,
  Info,
  Loader2,
  Lock,
  Microscope,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { UnifiedVerdict } from "@/types/workbench";
import { deriveConnectionType, getRiskTierMeta } from "@/lib/riskTiers";

interface Signal {
  id: string;
  signal_id?: string;
  category?: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | "positive";
  title: string;
  detail: string;
  source?: string;
  confidence?: number;
  risk_contribution?: number;
  verified?: boolean;
}

interface CheckEntry {
  status: "PASSED" | "PARTIAL" | "WARNING" | "DETECTED" | "FAILED" | "UNAVAILABLE" | "NOT_CHECKED";
  detail: string;
  timestamp: string;
  error_kind?: string | null;
}

export interface DeepScanResponse {
  host: string;
  normalized_url?: string | null;
  redirect_unwrapped?: boolean;
  wrapper_host?: string | null;
  is_prohibited_internal?: boolean;
  fast_path_score: number;
  model_probability?: number | null;
  threat_risk_score?: number;
  detection_confidence?: number;
  evidence_confidence?: number;
  verification_coverage?: number;
  infra_checks_completed?: number;
  infra_checks_total?: number;
  threat_feeds_checked?: number;
  threat_feeds_total?: number;
  threat_feeds_pct?: number;
  deep_pending?: boolean;
  job_id?: string | null;
  confidence_explanation?: string;
  checks_completed?: string[];
  checks_unavailable?: string[];
  detection_layers?: Array<Record<string, unknown>>;
  unified_verdict?: UnifiedVerdict;
  verdict_reason?: string;
  classification?: string;
  risk_band?: string;
  model_version?: string;
  evaluated_at?: string;
  checks?: Record<string, CheckEntry>;
  threat_intel?: {
    providers?: Array<{ provider: string; status: string; evidence: string }>;
    providers_checked?: string[];
    providers_unavailable?: string[];
    optional_unconfigured?: string[];
    confirmed_malicious?: boolean;
  };
  score_diff?: {
    initial_score: number;
    final_score: number;
    delta: number;
    why_changed: string;
    added_findings: Array<{ signal_id: string; source: string; risk_contribution: number }>;
  };
  enrichment: {
    dns: {
      status: string;
      address_count?: number;
      reason?: string;
      error_kind?: string;
      infrastructure?: {
        has_ns?: boolean;
        has_mx?: boolean;
        has_spf?: boolean;
        dnssec_validated?: boolean;
        nameservers?: string[];
      };
    };
    tls: {
      status: string;
      verified?: boolean;
      issuer?: string | null;
      days_remaining?: number;
      cert_age_days?: number;
      verify_error?: string;
      protocol?: string;
      reason?: string;
      error_kind?: string;
    };
    whois: {
      status: string;
      registrar?: string | null;
      created?: string;
      domain_age_days?: number;
      privacy_protected?: boolean;
      reason?: string;
    };
    redirects?: {
      status: string;
      hop_count?: number;
      cross_domain?: boolean;
      redirect_to_private?: boolean;
      reason?: string;
      http_security?: {
        final_status?: number;
        hsts?: boolean;
        csp?: boolean;
        x_frame_options?: string | null;
        server?: string | null;
        page_title?: string | null;
        has_password_input?: boolean;
        external_form_host?: string | null;
        title_brand_mismatch?: string | null;
      };
    };
    signals: Signal[];
  };
  final_verdict: "BENIGN" | "SUSPICIOUS" | "PHISHING" | "MALICIOUS" | "UNKNOWN";
  final_risk_score: number;
  page_capture: { status: string; reason: string };
  brand_check?: { status: string; reason: string };
  analysis_ms: number;
}

const UNIFIED_COPY: Record<
  UnifiedVerdict,
  { title: string; tone: string; Icon: typeof ShieldCheck }
> = {
  SAFE_TO_VISIT: {
    title: "SAFE TO VISIT · ALL CHECKS PASSED",
    tone: "border-emerald-200 bg-emerald-50 text-emerald-950",
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    title: "SUSPICIOUS · REVIEW ADVISED",
    tone: "border-amber-200 bg-amber-50 text-amber-950",
    Icon: AlertTriangle,
  },
  BLOCKED: {
    title: "PROTECTED · THREAT BLOCKED",
    tone: "border-rose-300 bg-rose-100 text-rose-950",
    Icon: ShieldAlert,
  },
  VERIFICATION_INCOMPLETE: {
    title: "UNKNOWN · VERIFICATION INCOMPLETE",
    tone: "border-slate-300 bg-slate-100 text-slate-900",
    Icon: Info,
  },
};

const SEVERITY_STYLE: Record<Signal["severity"], { label: string; chip: string }> = {
  critical: { label: "Threat detected", chip: "bg-rose-200 text-rose-950 border-rose-300" },
  high: { label: "High threat", chip: "bg-rose-100 text-rose-700 border-rose-200" },
  medium: { label: "Suspicious / config", chip: "bg-amber-100 text-amber-800 border-amber-200" },
  low: { label: "Low concern", chip: "bg-slate-100 text-slate-700 border-slate-200" },
  info: { label: "Context", chip: "bg-slate-100 text-slate-600 border-slate-200" },
  positive: { label: "Verified check", chip: "bg-emerald-100 text-emerald-700 border-emerald-200" },
};

const CHECK_BADGE: Record<CheckEntry["status"], string> = {
  PASSED: "bg-emerald-100 text-emerald-800",
  PARTIAL: "bg-amber-100 text-amber-900",
  WARNING: "bg-amber-100 text-amber-900",
  DETECTED: "bg-rose-100 text-rose-800",
  FAILED: "bg-rose-50 text-rose-700",
  UNAVAILABLE: "bg-slate-200 text-slate-700",
  NOT_CHECKED: "bg-slate-100 text-slate-500",
};

function ageText(days?: number): string {
  if (days === undefined) return "Not published";
  if (days < 60) return `${String(days)} ${days === 1 ? "day" : "days"} old`;
  if (days < 730) return `${String(Math.round(days / 30))} months old`;
  return `${String(Math.floor(days / 365))} years old`;
}

function resolveUnifiedFromLegacy(data: DeepScanResponse): UnifiedVerdict {
  if (data.unified_verdict) {
    return data.unified_verdict;
  }
  if (data.final_verdict === "PHISHING" || data.final_verdict === "MALICIOUS") {
    return "BLOCKED";
  }
  if (data.final_verdict === "SUSPICIOUS") {
    return "SUSPICIOUS";
  }
  return "VERIFICATION_INCOMPLETE";
}

export function DeepAnalysisPanel({
  url,
  quickScore,
  accessToken,
  autoRun = false,
  onStatusChange,
  onAnalysisComplete,
}: {
  url: string;
  quickScore: number;
  accessToken?: string | null;
  autoRun?: boolean;
  onStatusChange?: (running: boolean) => void;
  onAnalysisComplete?: (result: DeepScanResponse) => void;
}) {
  const [state, setState] = useState<"idle" | "running" | "done" | "error">("idle");
  const [data, setData] = useState<DeepScanResponse | null>(null);
  const [errorDetail, setErrorDetail] = useState<string | null>(null);

  const run = useCallback(async (forceRefresh = false) => {
    setState("running");
    onStatusChange?.(true);
    setErrorDetail(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (accessToken) {
        headers.Authorization = `Bearer ${accessToken}`;
      }
      const res = await fetch("/api/v1/deep-scan", {
        method: "POST",
        headers,
        body: JSON.stringify({ url, force_refresh: forceRefresh }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        setErrorDetail(
          res.status === 401
            ? "Sign in with an Analyst or Admin account to run live domain inspections."
            : res.status === 403
              ? "Read-Only Viewers cannot initiate external domain probes."
              : (body.detail ?? `Unable to run deep inspection right now (HTTP ${String(res.status)}).`),
        );
        setState("error");
        return;
      }
      const payload = (await res.json()) as DeepScanResponse;
      setData(payload);
      setState("done");
      onAnalysisComplete?.(payload);
    } catch {
      setErrorDetail(
        "Could not run the live lookup right now — verify your connection or session and try again.",
      );
      setState("error");
    } finally {
      onStatusChange?.(false);
    }
  }, [accessToken, onAnalysisComplete, onStatusChange, url]);

  useEffect(() => {
    if (autoRun && accessToken && state === "idle") {
      void run(false);
    }
  }, [autoRun, accessToken, run, state]);

  useEffect(() => {
    if (!data?.deep_pending || !data?.job_id) return;
    let active = true;
    const jobId = data.job_id;
    let attempts = 0;

    const poll = async () => {
      if (!active || attempts >= 10) return;
      attempts += 1;
      try {
        const headers: Record<string, string> = {};
        if (accessToken) {
          headers.Authorization = `Bearer ${accessToken}`;
        }
        const res = await fetch(`/api/v1/deep-scan/status/${encodeURIComponent(jobId)}`, {
          headers,
        });
        if (res.ok && active) {
          const updated = (await res.json()) as DeepScanResponse;
          setData(updated);
          onAnalysisComplete?.(updated);
          if (!updated.deep_pending) return;
        }
      } catch {
        // Retain fast <1s probe evidence cleanly
      }
      if (active && attempts < 10) {
        setTimeout(() => void poll(), 900);
      }
    };

    const timer = setTimeout(() => void poll(), 850);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [accessToken, data?.deep_pending, data?.job_id, onAnalysisComplete]);

  const unified = data ? resolveUnifiedFromLegacy(data) : null;
  const copy = unified ? UNIFIED_COPY[unified] : null;
  const tls = data?.enrichment.tls;
  const who = data?.enrichment.whois;
  const threatScore100 = data ? (data.threat_risk_score ?? Math.round(data.final_risk_score * 100)) : 0;
  const confidence100 = data ? (data.evidence_confidence ?? data.detection_confidence ?? null) : null;
  const coverage100 = data?.verification_coverage ?? null;
  const checksList = data?.checks ? Object.entries(data.checks) : [];
  const checkedSources = data?.threat_intel?.providers_checked ?? [];
  const unavailableSources = data?.threat_intel?.providers_unavailable ?? [];

  return (
    <section className="editorial-card p-5 sm:p-7" aria-live="polite">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl bg-emerald-900 text-amber-200">
            <Microscope className="h-5 w-5" />
          </span>
          <div>
            <h3 className="text-lg font-extrabold text-[#062116]">Live Deep Verification</h3>
            <p className="mt-0.5 max-w-xl text-sm text-slate-600">
              Executes live SSRF-pinned DNS, TLS certificate chain validation, RDAP registry lookup,
              hop-by-hop redirect inspection, and active threat-intelligence feeds without loading the target page.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void run(state === "done")}
          disabled={state === "running"}
          className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#0a3a28] px-5 py-2.5 text-sm font-bold text-white shadow-sm transition hover:bg-[#062116] disabled:opacity-60"
        >
          {state === "running" ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" /> Verifying live checks…
            </>
          ) : state === "done" ? (
            "Re-run Deep Verification"
          ) : (
            "Run Deep Verification"
          )}
        </button>
      </div>

      {state === "error" && (
        <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
          {errorDetail ??
            "Deep analysis is temporarily unavailable. Please try again in a moment."}
        </div>
      )}

      {state === "done" && data && copy && tls && who && (
        <div className="mt-5 space-y-4">
          <div className={`flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center ${copy.tone}`}>
            <copy.Icon className="h-8 w-8 shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-base font-extrabold">{copy.title}</span>
                {(() => {
                  const tierMeta = getRiskTierMeta(threatScore100, {
                    unifiedVerdict: data.unified_verdict,
                  });
                  const badgeCode =
                    data.classification === "INSUFFICIENT_EVIDENCE"
                      ? "INSUFFICIENT_EVIDENCE"
                      : tierMeta.code;
                  return (
                    <span className="rounded-md bg-white/85 px-2 py-0.5 font-mono text-[11px] font-bold">
                      {tierMeta.label} · {badgeCode}
                    </span>
                  );
                })()}
                {data.deep_pending && (
                  <span className="inline-flex items-center gap-1 rounded-md bg-slate-900/10 px-2 py-0.5 text-[11px] font-semibold">
                    <Loader2 className="h-3 w-3 animate-spin" /> Finalizing external feeds…
                  </span>
                )}
              </div>
              <div className="mt-0.5 text-sm opacity-90">
                {data.verdict_reason ?? data.score_diff?.why_changed}
              </div>
            </div>
            <div className="grid shrink-0 grid-cols-2 gap-3 text-center text-xs font-semibold sm:grid-cols-4 sm:text-right">
              <div>
                <div className="text-[10px] uppercase opacity-75">Quick Score</div>
                <span className="text-base font-extrabold">{Math.round(quickScore * 100)}</span>
                <span className="opacity-70">/100</span>
              </div>
              <div>
                <div className="text-[10px] uppercase opacity-75">Threat Risk</div>
                <span className="text-base font-extrabold">{threatScore100}</span>
                <span className="opacity-70">/100</span>
              </div>
              <div>
                <div className="text-[10px] uppercase opacity-75">Confidence</div>
                <span className="text-base font-extrabold">
                  {confidence100 !== null ? `${String(confidence100)}%` : "N/A"}
                </span>
              </div>
              <div>
                <div className="text-[10px] uppercase opacity-75">Coverage</div>
                <span className="text-base font-extrabold">
                  {coverage100 !== null ? `${String(coverage100)}%` : "N/A"}
                </span>
                {typeof data.infra_checks_completed === "number" &&
                  typeof data.threat_feeds_checked === "number" && (
                    <div className="text-[10px] font-medium opacity-80">
                      Infra {String(data.infra_checks_completed)}/{String(data.infra_checks_total ?? 4)} · Feeds{" "}
                      {String(data.threat_feeds_checked)}/{String(data.threat_feeds_total ?? 6)} (
                      {String(data.threat_feeds_pct ?? 0)}%)
                    </div>
                  )}
              </div>
            </div>
          </div>

          {(data.score_diff || data.confidence_explanation) && (
            <div className="space-y-1.5 rounded-2xl border border-slate-200 bg-slate-50/80 p-3.5 text-xs text-slate-700">
              {data.score_diff && (
                <div className="flex flex-wrap items-center justify-between gap-2 font-bold text-[#062116]">
                  <span>
                    Score Progression: {data.score_diff.initial_score}/100 {"->"} {data.score_diff.final_score}/100 (
                    {data.score_diff.delta >= 0 ? `+${String(data.score_diff.delta)}` : String(data.score_diff.delta)})
                  </span>
                  <span className="font-mono text-[11px] font-normal text-slate-500">
                    Model p={data.model_probability !== null && data.model_probability !== undefined ? data.model_probability.toFixed(4) : "uncalibrated"} · v{data.model_version ?? "1.0.0"}
                  </span>
                </div>
              )}
              {data.score_diff && <p className="text-slate-600">{data.score_diff.why_changed}</p>}
              {data.confidence_explanation && (
                <p className="text-slate-600">
                  <span className="font-semibold text-slate-800">Coverage &amp; Confidence: </span>
                  {data.confidence_explanation}
                </p>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <CalendarClock className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                Domain registration (context)
              </div>
              <div className="font-extrabold text-[#062116]">{ageText(who.domain_age_days)}</div>
              <div className="mt-0.5 break-words text-xs text-slate-500">
                {who.created ? `Registered ${who.created}` : (who.reason ?? "Registration date not published")}
                {who.registrar ? ` · ${who.registrar}` : ""}
                {who.privacy_protected ? " · Privacy-redacted" : ""}
              </div>
            </div>
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <Lock className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                TLS certificate
              </div>
              <div className="font-extrabold text-[#062116]">
                {deriveConnectionType(data.normalized_url ?? url, tls).label}
              </div>
              <div className="mt-0.5 break-words text-xs text-slate-500">
                {tls.status === "ok"
                  ? tls.verified
                    ? `Issued by ${tls.issuer ?? "recognised CA"} · ${String(tls.days_remaining ?? 0)}d left${tls.protocol ? ` · ${tls.protocol}` : ""}`
                    : (tls.verify_error ?? "Certificate validation failed.")
                  : tls.error_kind === "timeout" || tls.error_kind === "connection_reset" || tls.error_kind === "network_unreachable"
                    ? `Port 443 probe ${tls.error_kind.replace("_", " ")} (${tls.reason ?? "network"}) — may reflect an ISP/firewall block rather than lack of HTTPS.`
                    : (tls.reason ?? "Could not complete a trusted HTTPS handshake.")}
              </div>
            </div>
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <Globe2 className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                DNS &amp; Hosting
              </div>
              <div className="font-extrabold text-[#062116]">
                {data.enrichment.dns.status === "ok"
                  ? `Public (${String(data.enrichment.dns.address_count ?? 1)} IP)`
                  : data.enrichment.dns.status === "blocked"
                    ? "Blocked internal target"
                    : (data.enrichment.dns.error_kind ?? "Unresolved")}
              </div>
              <div className="mt-0.5 break-words text-xs text-slate-500">{data.host}</div>
              {data.enrichment.dns.infrastructure && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {data.enrichment.dns.infrastructure.has_ns && (
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800">NS</span>
                  )}
                  {data.enrichment.dns.infrastructure.has_mx && (
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800">MX</span>
                  )}
                  {data.enrichment.dns.infrastructure.has_spf && (
                    <span className="rounded bg-emerald-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-emerald-800">SPF</span>
                  )}
                  {data.enrichment.dns.infrastructure.dnssec_validated && (
                    <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[10px] font-bold text-indigo-800">DNSSEC</span>
                  )}
                </div>
              )}
            </div>
          </div>

          {data.enrichment.redirects?.http_security?.final_status && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-slate-200 bg-white px-4 py-2.5 text-xs text-slate-700">
              <div className="min-w-0 truncate">
                <span className="font-bold text-[#062116]">Passive HTTP &amp; Content: </span>
                <span>HTTP {data.enrichment.redirects.http_security.final_status}</span>
                {data.enrichment.redirects.http_security.page_title && (
                  <span className="text-slate-500"> · Title: &ldquo;{data.enrichment.redirects.http_security.page_title}&rdquo;</span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {data.enrichment.redirects.http_security.hsts && (
                  <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-800">HSTS</span>
                )}
                {data.enrichment.redirects.http_security.csp && (
                  <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-mono text-[10px] font-bold text-emerald-800">CSP</span>
                )}
                {data.enrichment.redirects.http_security.has_password_input && (
                  <span className="rounded-full bg-amber-100 px-2 py-0.5 font-mono text-[10px] font-bold text-amber-900">Password Form</span>
                )}
                {data.enrichment.redirects.http_security.title_brand_mismatch && (
                  <span className="rounded-full bg-rose-100 px-2 py-0.5 font-mono text-[10px] font-bold text-rose-800">
                    Spoofs {data.enrichment.redirects.http_security.title_brand_mismatch}
                  </span>
                )}
              </div>
            </div>
          )}

          {checksList.length > 0 && (
            <div className="rounded-2xl border border-slate-200 bg-white p-4">
              <div className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                Verification Checks Executed
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {checksList.map(([name, info]) => (
                  <div key={name} className="rounded-xl border border-slate-100 bg-slate-50 px-3 py-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold capitalize text-slate-800">{name.replace(/_/g, " ")}</span>
                      <span className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${CHECK_BADGE[info.status]}`}>
                        {info.status}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-[11px] text-slate-500" title={info.detail}>
                      {info.detail}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {data.enrichment.signals.length > 0 && (
            <div>
              <div className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                Evidence Findings
              </div>
              <ul className="space-y-2">
                {data.enrichment.signals.map((s) => (
                  <li
                    key={s.id}
                    className="flex flex-col gap-1 rounded-xl border border-slate-200 bg-white p-3 sm:flex-row sm:items-start sm:justify-between"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-sm font-bold text-[#062116]">
                        {s.severity === "positive" ? (
                          <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                        ) : (
                          <AlertTriangle className="h-4 w-4 text-amber-600" />
                        )}
                        {s.title}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-600">{s.detail}</div>
                      {s.source && (
                        <div className="mt-1 font-mono text-[10px] text-slate-400">
                          Source: {s.source}
                          {typeof s.confidence === "number" ? ` · Confidence: ${String(s.confidence)}%` : ""}
                        </div>
                      )}
                    </div>
                    <span
                      className={`shrink-0 self-start rounded-full border px-2 py-0.5 text-[10px] font-bold ${SEVERITY_STYLE[s.severity].chip}`}
                    >
                      {SEVERITY_STYLE[s.severity].label}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="flex flex-col gap-1.5 rounded-xl border border-dashed border-slate-300 bg-slate-50 p-3 text-xs text-slate-600">
            <div className="flex items-start gap-2">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
              <span>
                Active threat feeds checked: {checkedSources.length > 0 ? checkedSources.join(", ") : "none active"}.{" "}
                {unavailableSources.length > 0
                  ? `Unavailable / failed: ${unavailableSources.join(", ")}. `
                  : ""}
                {(data.threat_intel?.optional_unconfigured?.length ?? 0) > 0
                  ? `Optional BYO-key feeds not configured: ${data.threat_intel?.optional_unconfigured?.join(", ")}.`
                  : ""}
              </span>
            </div>
            <div className="pl-6 text-[11px] text-slate-500">
              {data.page_capture.reason} Completed in {(data.analysis_ms / 1000).toFixed(2)}s
              {data.evaluated_at ? ` at ${data.evaluated_at}` : ""}.
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
