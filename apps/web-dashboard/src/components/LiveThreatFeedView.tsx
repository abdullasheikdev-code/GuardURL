"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Chrome,
  Clock,
  Copy,
  Database,
  Download,
  ExternalLink,
  FileSearch,
  Globe2,
  Info,
  KeyRound,
  Layers,
  Lock,
  Radio,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { getRiskTierMeta } from "@/lib/riskTiers";
import type { AuthSessionResponse, UnifiedVerdict } from "@/types/workbench";

export interface LiveVerdictEvent {
  schema_version: string;
  event_id: string;
  tenant_id: string;
  url_hash: string;
  occurred_at: string;
  trace_id: string;
  scan_id: string;
  raw_url: string;
  normalized_host: string;
  verdict: "BENIGN" | "SUSPICIOUS" | "PHISHING" | "MALICIOUS" | "UNKNOWN";
  risk_score: number;
  scan_stage: "FINAL";
  lexical_features: Record<string, unknown>;
  enrichment_data: Record<string, unknown>;
  shap_explanation: {
    base_value?: number | null;
    model_version?: string | null;
    top_features?: Array<{
      feature: string;
      label?: string;
      value?: number;
      contribution: number;
      direction?: string;
    }>;
  };
  screenshot_s3_key: string | null;
  matched_brand: string | null;
}

interface SignalEntry {
  id?: string;
  signal_id?: string;
  category?: string;
  severity?: "critical" | "high" | "medium" | "low" | "info" | "positive" | string;
  title?: string;
  detail?: string;
  evidence?: string;
  source?: string;
  risk_contribution?: number;
  verified?: boolean;
}

interface CheckStatusEntry {
  status?: string;
  detail?: string;
  error_kind?: string | null;
  timestamp?: string;
}

interface ThreatIntelProviderEntry {
  provider?: string;
  status?: string;
  evidence?: string;
  confidence?: number;
}

interface DetectionLayerEntry {
  layer?: string;
  label?: string;
  status?: string;
  verdict?: string;
  score?: number;
  detail?: string;
}

const FEATURE_LABELS: Record<string, string> = {
  url_length: "Overall Link Length",
  host_length: "Hostname Length",
  path_length: "URL Path Length",
  query_length: "Query String Length",
  digit_ratio: "Numeric Character Density",
  letter_ratio: "Alphabetic Character Ratio",
  special_char_count: "Special Delimiter & Symbol Count",
  host_entropy: "Hostname Shannon Entropy",
  path_entropy: "Path Shannon Entropy",
  subdomain_depth: "Subdomain Nesting Depth",
  tld_category: "Top-Level Domain Risk Tier",
  is_ip_host: "Direct Numeric IP Host",
  is_punycode: "IDN / Punycode Homoglyph Encoding",
  has_at_symbol: "Embedded '@' Credential Trick",
  has_explicit_port: "Non-Standard Port Specified",
  has_double_slash_path: "Nested '//' Redirect Pattern",
  suspicious_keyword_count: "Account / Credential Lure Keywords",
  brand_in_subdomain_or_path: "Brand Keyword Outside Official Root",
  hyphen_count: "Hostname Hyphenation Count",
  is_shortener: "URL Shortener Redirector",
  longest_token_length: "Longest Unbroken Token",
  path_depth: "Directory Path Depth",
  query_param_count: "Query Parameter Count",
  hex_encoding_ratio: "Hex Percent-Encoding Density",
  https_scheme: "HTTPS Scheme Present",
};

const DEFAULT_ACTION = {
  label: "Run Deep Verification",
  tone: "border-slate-300 bg-slate-100 text-slate-900",
  description:
    "Lexical screening completed only; verify DNS, TLS certificate, RDAP age, and live threat feeds before trusting.",
};

const ACTION_COPY: Record<
  string,
  { label: string; tone: string; description: string }
> = {
  BLOCK_AND_QUARANTINE: {
    label: "Block & Quarantine",
    tone: "border-rose-300 bg-rose-100 text-rose-950",
    description:
      "Deny employee click-through, purge related mail/chat delivery, and flag domain on tenant blocklist.",
  },
  SOC_ANALYST_TRIAGE: {
    label: "SOC Analyst Triage",
    tone: "border-amber-300 bg-amber-100 text-amber-950",
    description:
      "Hold behind interstitial warning until analyst reviews TLS, redirects, and page artifacts.",
  },
  AWAITING_DEEP_VERIFICATION: DEFAULT_ACTION,
  VERIFY_EXTERNAL_CHECKS: {
    label: "Incomplete External Verification",
    tone: "border-amber-200 bg-amber-50 text-amber-900",
    description: "One or more live infrastructure or threat-intel checks were unreachable; re-scan before whitelisting.",
  },
  ALLOW_AND_MONITOR: {
    label: "Allow & Monitor",
    tone: "border-emerald-300 bg-emerald-100 text-emerald-950",
    description: "All required infrastructure, TLS, registration, redirect, and active threat-intel checks passed cleanly.",
  },
};

const CHECK_TITLES: Record<string, string> = {
  dns: "DNS & SSRF Validation",
  tls: "TLS / SSL Certificate",
  domain_registration: "RDAP / WHOIS Registry",
  redirect_chain: "Redirect & Passive HTTP",
  threat_intelligence: "Active Threat Feeds",
};

function friendlyFeatureName(name: string): string {
  return (
    FEATURE_LABELS[name] ??
    name
      .split("_")
      .map((part) => (part ? `${part.charAt(0).toUpperCase()}${part.slice(1)}` : ""))
      .join(" ")
  );
}

function relativeTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return "recent";
  const diffSec = Math.max(0, Math.round((Date.now() - parsed) / 1000));
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${String(diffSec)}s ago`;
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `${String(mins)}m ago`;
  return `${String(Math.round(mins / 60))}h ago`;
}

function exactUtcTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso;
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function deriveUnifiedVerdict(ev: LiveVerdictEvent): UnifiedVerdict {
  const rawUnified = ev.enrichment_data?.unified_verdict;
  if (
    rawUnified === "BLOCKED" ||
    rawUnified === "SUSPICIOUS" ||
    rawUnified === "VERIFICATION_INCOMPLETE" ||
    rawUnified === "SAFE_TO_VISIT"
  ) {
    return rawUnified;
  }
  if (ev.verdict === "PHISHING" || ev.verdict === "MALICIOUS") return "BLOCKED";
  if (ev.verdict === "SUSPICIOUS") return "SUSPICIOUS";
  if (ev.verdict === "BENIGN") return "SAFE_TO_VISIT";
  return "VERIFICATION_INCOMPLETE";
}

function verdictMeta(ev: LiveVerdictEvent): {
  label: string;
  shortLabel: string;
  pill: string;
  accentBar: string;
  filterKey: "BLOCK" | "WARN" | "SAFE";
} {
  const unified = deriveUnifiedVerdict(ev);
  if (unified === "BLOCKED") {
    const isPhish = ev.verdict === "PHISHING";
    return {
      label: isPhish ? "Phishing Blocked" : "Threat Blocked",
      shortLabel: isPhish ? "PHISHING BLOCKED" : "THREAT BLOCKED",
      pill: "border-rose-200 bg-rose-50 text-rose-800",
      accentBar: "bg-rose-600",
      filterKey: "BLOCK",
    };
  }
  if (unified === "SUSPICIOUS") {
    return {
      label: "Suspicious · Review",
      shortLabel: "SUSPICIOUS",
      pill: "border-amber-200 bg-amber-50 text-amber-900",
      accentBar: "bg-amber-500",
      filterKey: "WARN",
    };
  }
  if (unified === "VERIFICATION_INCOMPLETE") {
    return {
      label: "Verification Incomplete",
      shortLabel: "UNVERIFIED",
      pill: "border-slate-300 bg-slate-100 text-slate-800",
      accentBar: "bg-slate-400",
      filterKey: "WARN",
    };
  }
  return {
    label: "Verified Safe",
    shortLabel: "SAFE TO VISIT",
    pill: "border-emerald-200 bg-emerald-50 text-emerald-800",
    accentBar: "bg-emerald-600",
    filterKey: "SAFE",
  };
}

function checkStatusBadge(status?: string): string {
  const s = (status ?? "NOT_CHECKED").toUpperCase();
  if (s === "PASSED") return "border-emerald-200 bg-emerald-50 text-emerald-800";
  if (s === "DETECTED" || s === "BLOCKED") return "border-rose-200 bg-rose-50 text-rose-800";
  if (s === "PARTIAL" || s === "WARNING") return "border-amber-200 bg-amber-50 text-amber-900";
  if (s === "FAILED") return "border-rose-200 bg-rose-50/70 text-rose-700";
  return "border-slate-200 bg-slate-100 text-slate-700";
}

function signalTone(severity?: string): string {
  const s = (severity ?? "info").toLowerCase();
  if (s === "critical" || s === "high") return "border-rose-200 bg-rose-50 text-rose-900";
  if (s === "medium") return "border-amber-200 bg-amber-50 text-amber-900";
  if (s === "positive") return "border-emerald-200 bg-emerald-50 text-emerald-900";
  return "border-slate-200 bg-slate-50 text-slate-800";
}

function synthesizeRationale(ev: LiveVerdictEvent): string {
  const explicit = ev.enrichment_data?.verdict_reason;
  if (typeof explicit === "string" && explicit.trim().length > 0) {
    return explicit.trim();
  }
  const unified = deriveUnifiedVerdict(ev);
  const score100 = Math.round(ev.risk_score * 100);
  const stage = ev.enrichment_data?.stage === "DEEP_ANALYSIS" ? "live deep verification" : "real-time lexical ML screening";
  const top = (ev.shap_explanation?.top_features ?? []).slice(0, 3);
  const driverNames = top.map((f) => friendlyFeatureName(f.feature)).join(", ");

  if (unified === "BLOCKED") {
    return `Blocked at ${String(score100)}/100 threat risk during ${stage}${
      ev.matched_brand ? ` with visual/brand impersonation targeting ${ev.matched_brand}` : ""
    }${driverNames ? `. Key risk drivers: ${driverNames}.` : "."}`;
  }
  if (unified === "SUSPICIOUS") {
    return `Flagged for SOC review at ${String(score100)}/100 threat risk during ${stage}${
      driverNames ? ` driven by ${driverNames}` : ""
    }. Live analyst triage recommended before allowing user access.`;
  }
  if (unified === "VERIFICATION_INCOMPLETE") {
    return `Lexical risk is ${String(score100)}/100, but full external infrastructure and threat-intelligence checks have not finished or were partially unreachable. GuardURL never marks unverified URLs as Safe To Visit.`;
  }
  return `Cleared during ${stage} with low risk (${String(score100)}/100) and zero active phishing, malware, or impersonation indicators.`;
}

function defaultActionKey(ev: LiveVerdictEvent): string {
  const raw = ev.enrichment_data?.recommended_action;
  if (typeof raw === "string" && raw in ACTION_COPY) return raw;
  const unified = deriveUnifiedVerdict(ev);
  if (unified === "BLOCKED") return "BLOCK_AND_QUARANTINE";
  if (unified === "SUSPICIOUS") return "SOC_ANALYST_TRIAGE";
  if (unified === "SAFE_TO_VISIT") return "ALLOW_AND_MONITOR";
  return ev.enrichment_data?.stage === "DEEP_ANALYSIS"
    ? "VERIFY_EXTERNAL_CHECKS"
    : "AWAITING_DEEP_VERIFICATION";
}

interface LiveThreatFeedViewProps {
  session: AuthSessionResponse | null;
  onOpenAuth: () => void;
  onGoToScanner: (targetUrl?: string) => void;
}

export function LiveThreatFeedView({
  session,
  onOpenAuth,
  onGoToScanner,
}: LiveThreatFeedViewProps) {
  const [events, setEvents] = useState<LiveVerdictEvent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<"ALL" | "BLOCK" | "WARN" | "SAFE">("ALL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [streamStatus, setStreamStatus] = useState<"connecting" | "live" | "offline" | "unauth">(
    session ? "connecting" : "unauth",
  );
  const [refreshTick, setRefreshTick] = useState<number>(0);

  useEffect(() => {
    if (!session?.access_token) {
      setStreamStatus("unauth");
      setEvents([]);
      return;
    }

    let cancelled = false;
    setStreamStatus("connecting");

    const loadHistory = async () => {
      try {
        const res = await fetch("/realtime/api/v1/feed", {
          headers: { Authorization: `Bearer ${session.access_token}` },
        });
        if (!res.ok) throw new Error(String(res.status));
        const data = (await res.json()) as { events: LiveVerdictEvent[] };
        if (!cancelled) {
          setEvents(data.events ?? []);
          const first = data.events?.[0];
          if (first) {
            setSelectedId((prev) => prev ?? first.event_id);
          }
        }
      } catch {
        if (!cancelled) setStreamStatus("offline");
      }
    };
    void loadHistory();

    const streamUrl = `/realtime/api/v1/events?token=${encodeURIComponent(session.access_token)}`;
    const source = new EventSource(streamUrl);

    source.addEventListener("connected", () => {
      if (!cancelled) setStreamStatus("live");
    });

    source.addEventListener("verdict", (raw) => {
      if (cancelled) return;
      try {
        const ev = JSON.parse((raw as MessageEvent<string>).data) as LiveVerdictEvent;
        setEvents((prev) => {
          const hadSelectedScan = prev.some(
            (item) => item.event_id === selectedId && item.scan_id === ev.scan_id,
          );
          const deduped = prev.filter(
            (item) => item.event_id !== ev.event_id && item.scan_id !== ev.scan_id,
          );
          if (hadSelectedScan) {
            setSelectedId(ev.event_id);
          }
          return [ev, ...deduped].slice(0, 50);
        });
        setSelectedId((prev) => prev ?? ev.event_id);
      } catch {
        // ignore malformed event frame
      }
    });

    source.onerror = () => {
      if (!cancelled) setStreamStatus("offline");
    };

    return () => {
      cancelled = true;
      source.close();
    };
  }, [session?.access_token, refreshTick]);

  const counts = useMemo(() => {
    let blocked = 0;
    let warn = 0;
    let safe = 0;
    for (const ev of events) {
      const fk = verdictMeta(ev).filterKey;
      if (fk === "BLOCK") blocked += 1;
      else if (fk === "WARN") warn += 1;
      else safe += 1;
    }
    return { total: events.length, blocked, warn, safe };
  }, [events]);

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (filter !== "ALL" && verdictMeta(ev).filterKey !== filter) return false;
      if (!q) return true;
      return (
        ev.normalized_host.toLowerCase().includes(q) ||
        ev.raw_url.toLowerCase().includes(q) ||
        ev.trace_id.toLowerCase().includes(q) ||
        (ev.matched_brand ?? "").toLowerCase().includes(q)
      );
    });
  }, [events, filter, searchQuery]);

  const selectedEvent = useMemo(() => {
    return (
      filteredEvents.find((ev) => ev.event_id === selectedId) ??
      filteredEvents[0] ??
      null
    );
  }, [filteredEvents, selectedId]);

  const topFactors = useMemo(() => {
    return (selectedEvent?.shap_explanation?.top_features ?? []).slice(0, 8);
  }, [selectedEvent]);

  const maxAbsContribution = useMemo(() => {
    return Math.max(
      0.01,
      ...topFactors.map((f) => Math.abs(Number(f.contribution ?? 0))),
    );
  }, [topFactors]);

  const handleCopyText = (key: string, text: string) => {
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
      setCopiedId(key);
      setTimeout(() => setCopiedId((prev) => (prev === key ? null : prev)), 1800);
    }
  };

  const handleExportLedger = () => {
    const blob = new Blob([JSON.stringify(filteredEvents, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `guardurl-live-verdicts-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <section className="rounded-3xl border border-[#c9a24d]/25 bg-gradient-to-br from-[#041b12] via-[#062a1c] to-[#0b3c28] p-6 text-white shadow-xl sm:p-8">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-[#e5c97b]/35 bg-white/10 px-3 py-1 text-xs font-semibold text-[#f3dfb0]">
              <Radio className="h-3.5 w-3.5" />
              <span>Workspace SOC Verdict Stream &amp; Forensic Attribution</span>
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight sm:text-3xl">
              Live Organization Threat Feed
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm text-emerald-100/90">
              End-to-end incoming link triage scoped strictly to your tenant — combining lexical ML
              attribution, live DNS/TLS/RDAP telemetry, redirect behavior, and threat-intelligence
              evidence for every decision.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-bold ${
                streamStatus === "live"
                  ? "border-emerald-400/40 bg-emerald-500/20 text-emerald-100"
                  : streamStatus === "connecting"
                    ? "border-amber-300/40 bg-amber-500/20 text-amber-100"
                    : "border-white/20 bg-white/10 text-slate-200"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  streamStatus === "live"
                    ? "animate-pulse bg-emerald-400"
                    : streamStatus === "connecting"
                      ? "bg-amber-300"
                      : "bg-slate-400"
                }`}
              />
              <span>
                {streamStatus === "live"
                  ? "Live Stream Connected"
                  : streamStatus === "connecting"
                    ? "Connecting Stream…"
                    : streamStatus === "unauth"
                      ? "Sign In Required"
                      : "Stream Reconnecting"}
              </span>
            </div>

            {filteredEvents.length > 0 && (
              <button
                type="button"
                onClick={handleExportLedger}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#e5c97b]/35 bg-[#e5c97b]/15 px-3.5 py-2 text-xs font-bold text-[#f6e4b8] transition hover:bg-[#e5c97b]/25"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Export SOC Ledger</span>
              </button>
            )}

            <button
              type="button"
              onClick={() => setRefreshTick((n) => n + 1)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/20 bg-white/10 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-white/20"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>Reconnect</span>
            </button>
          </div>
        </div>

        {/* Live Telemetry Summary Strip */}
        {session && (
          <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded-2xl border border-white/10 bg-white/5 px-4 py-3">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-200/75">
                Links Audited
              </div>
              <div className="mt-1 text-2xl font-extrabold text-white">{counts.total}</div>
            </div>
            <div className="rounded-2xl border border-rose-400/20 bg-rose-500/10 px-4 py-3">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-rose-200">
                Threats Blocked
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-2xl font-extrabold text-white">{counts.blocked}</span>
                {counts.total > 0 && (
                  <span className="text-xs font-semibold text-rose-200">
                    ({Math.round((counts.blocked / counts.total) * 100)}%)
                  </span>
                )}
              </div>
            </div>
            <div className="rounded-2xl border border-amber-300/20 bg-amber-500/10 px-4 py-3">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-amber-200">
                Review / Unverified
              </div>
              <div className="mt-1 text-2xl font-extrabold text-white">{counts.warn}</div>
            </div>
            <div className="rounded-2xl border border-emerald-400/20 bg-emerald-500/10 px-4 py-3">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-emerald-200">
                Verified Safe
              </div>
              <div className="mt-1 text-2xl font-extrabold text-white">{counts.safe}</div>
            </div>
          </div>
        )}
      </section>

      {!session ? (
        <section className="editorial-card p-8 text-center">
          <KeyRound className="mx-auto h-10 w-10 text-emerald-800" />
          <h2 className="mt-3 text-lg font-extrabold text-[#062116]">
            Sign in to view your workspace live feed
          </h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-600">
            Live threat events are strictly scoped to your authenticated organization so no other
            workspace can ever view your link activity.
          </p>
          <button
            type="button"
            onClick={onOpenAuth}
            className="mt-5 inline-flex items-center gap-2 rounded-xl bg-[#062116] px-5 py-2.5 text-sm font-bold text-white hover:bg-[#0c3a26]"
          >
            Sign In to Workspace
          </button>
        </section>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Incoming Link Verdicts Triage Queue */}
          <section className="editorial-card flex flex-col p-5 lg:col-span-5">
            <div className="space-y-3 border-b border-slate-100 pb-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-base font-extrabold text-[#062116]">Incoming Link Verdicts</h2>
                  <p className="text-xs text-slate-500">
                    {String(filteredEvents.length)} {filteredEvents.length === 1 ? "event" : "events"} in
                    workspace stream · newest first
                  </p>
                </div>
                <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-emerald-800">
                  Tenant Isolated
                </span>
              </div>

              {/* Filter Tabs with Counts */}
              <div className="flex flex-wrap items-center gap-1 rounded-xl bg-slate-100 p-1 text-xs font-semibold">
                {(
                  [
                    ["ALL", "All", counts.total],
                    ["BLOCK", "Blocked", counts.blocked],
                    ["WARN", "Review / Unverified", counts.warn],
                    ["SAFE", "Safe", counts.safe],
                  ] as const
                ).map(([key, label, n]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setFilter(key)}
                    className={`flex-1 rounded-lg px-2 py-1.5 text-[11px] transition ${
                      filter === key
                        ? "bg-[#062116] text-white shadow-sm"
                        : "text-slate-600 hover:text-[#062116]"
                    }`}
                  >
                    {label} ({n})
                  </button>
                ))}
              </div>

              {/* Domain / Trace Search */}
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter by hostname, URL path, brand, or trace ID…"
                  className="w-full rounded-xl border border-slate-200 bg-slate-50/80 py-2 pl-8 pr-3 text-xs text-slate-800 placeholder-slate-400 outline-none focus:border-emerald-700 focus:bg-white"
                />
              </div>
            </div>

            {filteredEvents.length === 0 ? (
              <div className="py-12 text-center">
                <Sparkles className="mx-auto h-8 w-8 text-emerald-700/60" />
                <div className="mt-2 text-sm font-bold text-[#062116]">
                  {events.length === 0 ? "Waiting for your first live check" : "No matching verdict events"}
                </div>
                <p className="mx-auto mt-1 max-w-sm text-xs text-slate-500">
                  {events.length === 0
                    ? "Scan any link in the URL Scanner or browse with GuardURL Web Shield — full verdicts and forensic evidence appear here immediately."
                    : "Clear your hostname search or switch filter category to view all workspace verdicts."}
                </p>
                {events.length === 0 && (
                  <button
                    type="button"
                    onClick={() => onGoToScanner()}
                    className="mt-4 rounded-xl bg-[#062116] px-4 py-2 text-xs font-bold text-white hover:bg-[#0c3a26]"
                  >
                    Open URL Scanner
                  </button>
                )}
              </div>
            ) : (
              <ul className="mt-3 max-h-[680px] space-y-2.5 overflow-y-auto pr-1">
                {filteredEvents.map((ev) => {
                  const meta = verdictMeta(ev);
                  const unified = deriveUnifiedVerdict(ev);
                  const active = selectedEvent?.event_id === ev.event_id;
                  const score100 = Math.round(ev.risk_score * 100);
                  const tier = getRiskTierMeta(score100, { unifiedVerdict: unified });
                  const stage =
                    ev.enrichment_data?.stage === "DEEP_ANALYSIS"
                      ? "Deep Verified"
                      : "Quick Screening";
                  const cov = ev.enrichment_data?.verification_coverage;
                  const tiChecked = ev.enrichment_data?.threat_feeds_checked;
                  const tiTotal = ev.enrichment_data?.threat_feeds_total;
                  const unwrapped = Boolean(ev.enrichment_data?.redirect_unwrapped);

                  return (
                    <li key={ev.event_id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(ev.event_id)}
                        className={`relative w-full overflow-hidden rounded-2xl border p-3.5 pl-4 text-left transition ${
                          active
                            ? "border-emerald-700 bg-emerald-50/60 shadow-md"
                            : "border-slate-200/90 bg-white hover:border-emerald-300 hover:shadow-xs"
                        }`}
                      >
                        <span
                          className={`absolute inset-y-0 left-0 w-1 ${meta.accentBar}`}
                          aria-hidden="true"
                        />

                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="truncate text-sm font-extrabold text-[#062116]">
                                {ev.normalized_host}
                              </span>
                              <span
                                className={`rounded-md px-1.5 py-0.5 text-[10px] font-bold ${
                                  stage === "Deep Verified"
                                    ? "bg-emerald-900/10 text-emerald-900"
                                    : "bg-slate-100 text-slate-600"
                                }`}
                              >
                                {stage}
                              </span>
                            </div>
                            <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">
                              {ev.raw_url}
                            </div>
                          </div>

                          <div className="flex shrink-0 flex-col items-end gap-1">
                            <span
                              className={`rounded-full border px-2.5 py-0.5 text-[10px] font-bold ${meta.pill}`}
                            >
                              {meta.label}
                            </span>
                            <span className="text-[11px] font-extrabold text-[#062116]">
                              {score100}/100 ·{" "}
                              <span className="font-semibold text-slate-500">{tier.label}</span>
                            </span>
                          </div>
                        </div>

                        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2 text-[10px] text-slate-500">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {ev.matched_brand && (
                              <span className="rounded bg-rose-100 px-1.5 py-0.5 font-bold text-rose-800">
                                Brand: {ev.matched_brand}
                              </span>
                            )}
                            {unwrapped && (
                              <span className="rounded bg-sky-100 px-1.5 py-0.5 font-bold text-sky-800">
                                Redirect Unwrapped
                              </span>
                            )}
                            {typeof cov === "number" && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-semibold text-slate-700">
                                Coverage {cov}%
                              </span>
                            )}
                            {typeof tiChecked === "number" && typeof tiTotal === "number" && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-semibold text-slate-700">
                                TI {tiChecked}/{tiTotal} feeds
                              </span>
                            )}
                            <span className="font-mono text-slate-400">
                              {ev.trace_id.slice(0, 14)}
                            </span>
                          </div>
                          <span className="inline-flex items-center gap-1 font-medium text-slate-500">
                            <Clock className="h-3 w-3" />
                            {relativeTime(ev.occurred_at)}
                          </span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Right: Corporate SOC End-to-End Decision Dossier */}
          <section className="editorial-card p-5 lg:col-span-7">
            <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-100 pb-4">
              <div>
                <h2 className="text-base font-extrabold text-[#062116]">
                  Why GuardURL Made This Decision
                </h2>
                <p className="text-xs text-slate-500">
                  Full forensic reasoning, live infrastructure probes, threat-intel provenance, and ML
                  factor attribution.
                </p>
              </div>
              {selectedEvent && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onGoToScanner(selectedEvent.raw_url)}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#062116] px-3 py-1.5 text-xs font-bold text-[#e5c97b] transition hover:brightness-110"
                  >
                    <FileSearch className="h-3.5 w-3.5" />
                    <span>Inspect in Scanner</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      handleCopyText("json", JSON.stringify(selectedEvent, null, 2))
                    }
                    className="inline-flex items-center gap-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-700 hover:border-emerald-400"
                  >
                    {copiedId === "json" ? (
                      <>
                        <Check className="h-3.5 w-3.5 text-emerald-600" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        <span>Copy JSON</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {!selectedEvent ? (
              <div className="py-16 text-center text-xs text-slate-500">
                Select any incoming link verdict on the left to inspect its full cybersecurity
                dossier.
              </div>
            ) : (
              (() => {
                const unified = deriveUnifiedVerdict(selectedEvent);
                const meta = verdictMeta(selectedEvent);
                const score100 = Math.round(selectedEvent.risk_score * 100);
                const tier = getRiskTierMeta(score100, { unifiedVerdict: unified });
                const ed = selectedEvent.enrichment_data ?? {};
                const isDeep = ed.stage === "DEEP_ANALYSIS";
                const actionKey = defaultActionKey(selectedEvent);
                const actionMeta = ACTION_COPY[actionKey] ?? DEFAULT_ACTION;
                const rationale = synthesizeRationale(selectedEvent);

                const confidence =
                  typeof ed.evidence_confidence === "number" ? ed.evidence_confidence : null;
                const coverage =
                  typeof ed.verification_coverage === "number" ? ed.verification_coverage : null;
                const infraDone =
                  typeof ed.infra_checks_completed === "number" ? ed.infra_checks_completed : null;
                const infraTotal =
                  typeof ed.infra_checks_total === "number" ? ed.infra_checks_total : 4;
                const tiChecked =
                  typeof ed.threat_feeds_checked === "number" ? ed.threat_feeds_checked : null;
                const tiTotal =
                  typeof ed.threat_feeds_total === "number" ? ed.threat_feeds_total : null;

                const checks = (ed.checks as Record<string, CheckStatusEntry> | undefined) ?? null;
                const signals = Array.isArray(ed.signals) ? (ed.signals as SignalEntry[]) : [];
                const tiProviders = Array.isArray(ed.threat_intel_providers)
                  ? (ed.threat_intel_providers as ThreatIntelProviderEntry[])
                  : [];
                const layers = Array.isArray(ed.detection_layers)
                  ? (ed.detection_layers as DetectionLayerEntry[])
                  : [];
                const scoreDiff = (ed.score_diff as
                  | {
                      initial_score?: number;
                      final_score?: number;
                      delta?: number;
                      why_changed?: string;
                    }
                  | undefined) ?? null;
                const tlsObj = (ed.tls as Record<string, unknown> | undefined) ?? null;
                const whoisObj = (ed.whois as Record<string, unknown> | undefined) ?? null;
                const redirObj = (ed.redirects as Record<string, unknown> | undefined) ?? null;

                return (
                  <div className="mt-4 space-y-5">
                    {/* 1. Executive Verdict Header + Target URL */}
                    <div className={`rounded-2xl border p-4 ${tier.pillClass}`}>
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="inline-flex items-center gap-1 rounded-full border border-current/20 bg-white/70 px-2.5 py-0.5 text-[10px] font-extrabold uppercase tracking-wider">
                              {unified === "SAFE_TO_VISIT" ? (
                                <ShieldCheck className="h-3 w-3" />
                              ) : unified === "BLOCKED" ? (
                                <ShieldAlert className="h-3 w-3" />
                              ) : (
                                <AlertTriangle className="h-3 w-3" />
                              )}
                              {meta.shortLabel}
                            </span>
                            <span className="rounded-full bg-white/70 px-2 py-0.5 text-[10px] font-bold">
                              {isDeep ? "Deep Live Verification" : "Fast Lexical Screening"}
                            </span>
                            {Boolean(ed.redirect_unwrapped) && (
                              <span className="rounded-full bg-white/80 px-2 py-0.5 text-[10px] font-bold">
                                Redirect Unwrapped: {String(ed.wrapper_host ?? "wrapper")} →{" "}
                                {selectedEvent.normalized_host}
                              </span>
                            )}
                          </div>
                          <div className="truncate text-lg font-extrabold text-[#062116]">
                            {selectedEvent.normalized_host}
                          </div>
                          <div className="flex items-center gap-1.5 font-mono text-xs text-slate-700 break-all">
                            <span className="truncate">{selectedEvent.raw_url}</span>
                            <button
                              type="button"
                              onClick={() => handleCopyText("url", selectedEvent.raw_url)}
                              className="shrink-0 rounded p-0.5 hover:bg-white/80"
                              title="Copy inspected URL"
                            >
                              {copiedId === "url" ? (
                                <Check className="h-3 w-3 text-emerald-700" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                            </button>
                          </div>
                        </div>

                        <div className="shrink-0 rounded-xl border border-current/15 bg-white/85 px-3.5 py-2 text-right shadow-xs">
                          <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
                            Threat Risk Index
                          </div>
                          <div className="text-2xl font-extrabold leading-tight text-[#062116]">
                            {score100} <span className="text-xs font-semibold text-slate-400">/ 100</span>
                          </div>
                          <div className="text-[11px] font-extrabold">{tier.label}</div>
                        </div>
                      </div>

                      {/* Executive Decision Narrative */}
                      <div className="mt-3 rounded-xl border border-slate-200/70 bg-white/90 p-3 text-xs leading-relaxed text-slate-800">
                        <div className="mb-1 text-[10px] font-extrabold uppercase tracking-wider text-slate-500">
                          Executive Decision Summary
                        </div>
                        {rationale}
                      </div>
                    </div>

                    {/* 2. Separated Risk vs Confidence vs Coverage + SOC Recommended Action */}
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
                      <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-3.5 sm:col-span-5">
                        <div className="flex items-center justify-between text-[11px] font-bold uppercase tracking-wider text-slate-500">
                          <span>Verification Telemetry</span>
                          <Activity className="h-3.5 w-3.5 text-emerald-700" />
                        </div>
                        <div className="mt-2.5 grid grid-cols-2 gap-2 text-xs">
                          <div className="rounded-xl bg-white p-2.5 border border-slate-100">
                            <div className="text-[10px] text-slate-500">Evidence Confidence</div>
                            <div className="text-sm font-extrabold text-[#062116]">
                              {confidence !== null ? `${confidence}%` : "N/A"}
                            </div>
                          </div>
                          <div className="rounded-xl bg-white p-2.5 border border-slate-100">
                            <div className="text-[10px] text-slate-500">Check Coverage</div>
                            <div className="text-sm font-extrabold text-[#062116]">
                              {coverage !== null ? `${coverage}%` : isDeep ? "Measured" : "20% (Lexical)"}
                            </div>
                          </div>
                          <div className="rounded-xl bg-white p-2.5 border border-slate-100">
                            <div className="text-[10px] text-slate-500">Infra Checks</div>
                            <div className="text-xs font-bold text-[#062116]">
                              {infraDone !== null ? `${infraDone}/${infraTotal} executed` : isDeep ? "Completed" : "0/4 (Quick Scan)"}
                            </div>
                          </div>
                          <div className="rounded-xl bg-white p-2.5 border border-slate-100">
                            <div className="text-[10px] text-slate-500">Threat Feeds</div>
                            <div className="text-xs font-bold text-[#062116]">
                              {tiChecked !== null && tiTotal !== null
                                ? `${tiChecked}/${tiTotal} active`
                                : isDeep
                                  ? "Checked"
                                  : "0 (Quick Scan)"}
                            </div>
                          </div>
                        </div>
                      </div>

                      <div className={`rounded-2xl border p-3.5 sm:col-span-7 ${actionMeta.tone}`}>
                        <div className="flex items-center justify-between text-[10px] font-extrabold uppercase tracking-wider opacity-80">
                          <span>Recommended SOC Policy Action</span>
                          <Lock className="h-3.5 w-3.5" />
                        </div>
                        <div className="mt-1.5 text-sm font-extrabold">{actionMeta.label}</div>
                        <p className="mt-1 text-xs leading-relaxed opacity-90">
                          {actionMeta.description}
                        </p>
                        {typeof ed.confidence_explanation === "string" && ed.confidence_explanation && (
                          <p className="mt-2 border-t border-current/15 pt-1.5 text-[11px] opacity-85">
                            {ed.confidence_explanation}
                          </p>
                        )}
                      </div>
                    </div>

                    {/* 3. Score Progression & Triggered Forensic Signals */}
                    {(scoreDiff || signals.length > 0) && (
                      <div className="rounded-2xl border border-slate-200 bg-white p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-[#062116]">
                            <Layers className="h-3.5 w-3.5 text-emerald-700" />
                            <span>Evidence Signals &amp; Risk Contribution</span>
                          </h3>
                          {scoreDiff && typeof scoreDiff.initial_score === "number" && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-bold text-slate-700">
                              Quick {scoreDiff.initial_score} <ArrowRight className="h-3 w-3" /> Deep{" "}
                              {scoreDiff.final_score} (
                              {(scoreDiff.delta ?? 0) >= 0 ? `+${scoreDiff.delta}` : scoreDiff.delta}{" "}
                              pts)
                            </span>
                          )}
                        </div>
                        {scoreDiff?.why_changed && (
                          <p className="mt-1.5 text-xs text-slate-600">{scoreDiff.why_changed}</p>
                        )}

                        {signals.length > 0 && (
                          <ul className="mt-3 space-y-2">
                            {signals.map((sig, idx) => {
                              const pts = Number(sig.risk_contribution ?? 0);
                              return (
                                <li
                                  key={`${sig.signal_id ?? sig.id ?? "sig"}-${idx}`}
                                  className={`rounded-xl border p-2.5 text-xs ${signalTone(sig.severity)}`}
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="font-extrabold">
                                      {sig.title ?? sig.signal_id ?? sig.id}
                                    </span>
                                    <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase">
                                      {sig.source && (
                                        <span className="rounded bg-white/80 px-1.5 py-0.5 text-slate-700">
                                          {sig.source}
                                        </span>
                                      )}
                                      <span className="rounded bg-white/80 px-1.5 py-0.5">
                                        {pts > 0 ? `+${pts} pts` : pts < 0 ? `${pts} pts` : "0 pts"}
                                      </span>
                                    </div>
                                  </div>
                                  {(sig.evidence || sig.detail) && (
                                    <p className="mt-1 text-[11px] opacity-90">
                                      {sig.evidence ?? sig.detail}
                                    </p>
                                  )}
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </div>
                    )}

                    {/* 4. Live Infrastructure & Threat Intelligence Check Matrix */}
                    <div className="rounded-2xl border border-slate-200 bg-white p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-[#062116]">
                          <Globe2 className="h-3.5 w-3.5 text-emerald-700" />
                          <span>5-Pillar Infrastructure &amp; Threat-Intel Checks</span>
                        </h3>
                        {!checks && (
                          <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[10px] font-bold text-slate-600">
                            Quick Screening Only — Run Deep Scan to Verify
                          </span>
                        )}
                      </div>

                      {checks ? (
                        <div className="mt-3 space-y-3">
                          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                            {Object.entries(checks).map(([key, item]) => (
                              <div
                                key={key}
                                className="rounded-xl border border-slate-200/80 bg-slate-50/50 p-2.5"
                              >
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-[11px] font-extrabold text-[#062116]">
                                    {CHECK_TITLES[key] ?? friendlyFeatureName(key)}
                                  </span>
                                  <span
                                    className={`rounded-full border px-2 py-0.5 text-[10px] font-extrabold ${checkStatusBadge(
                                      item.status,
                                    )}`}
                                  >
                                    {item.status ?? "NOT_CHECKED"}
                                  </span>
                                </div>
                                <p className="mt-1 text-[11px] text-slate-600">
                                  {item.detail ?? "No detail returned"}
                                </p>
                              </div>
                            ))}
                          </div>

                          {/* Concrete Infrastructure & Redirect Sub-facts */}
                          {(tlsObj || whoisObj || redirObj) && (
                            <div className="flex flex-wrap gap-2 text-[11px] text-slate-600">
                              {Boolean(tlsObj?.issuer) && (
                                <span className="rounded-lg bg-slate-100 px-2 py-1">
                                  TLS Issuer: <strong>{String(tlsObj?.issuer)}</strong>
                                </span>
                              )}
                              {typeof whoisObj?.domain_age_days === "number" && (
                                <span className="rounded-lg bg-slate-100 px-2 py-1">
                                  Domain Age:{" "}
                                  <strong>{String(whoisObj.domain_age_days)} days</strong>
                                  {whoisObj.created ? ` (${String(whoisObj.created)})` : ""}
                                </span>
                              )}
                              {Boolean(redirObj?.http_security && typeof redirObj.http_security === "object") && (
                                <span className="rounded-lg bg-slate-100 px-2 py-1">
                                  HTTP Security:{" "}
                                  <strong>
                                    {[
                                      (redirObj?.http_security as Record<string, unknown>)?.hsts
                                        ? "HSTS"
                                        : null,
                                      (redirObj?.http_security as Record<string, unknown>)?.csp
                                        ? "CSP"
                                        : null,
                                    ]
                                      .filter(Boolean)
                                      .join(" · ") || "Standard headers"}
                                  </strong>
                                </span>
                              )}
                            </div>
                          )}

                          {/* Itemized Threat Intelligence Feed Matrix */}
                          {tiProviders.length > 0 && (
                            <div className="border-t border-slate-100 pt-2.5">
                              <div className="mb-2 text-[10px] font-extrabold uppercase tracking-wider text-slate-500">
                                Per-Feed Threat Intelligence Results
                              </div>
                              <div className="flex flex-wrap gap-1.5">
                                {tiProviders.map((prov, pIdx) => {
                                  const st = (prov.status ?? "UNAVAILABLE").toUpperCase();
                                  const cls =
                                    st === "CONFIRMED_MALICIOUS"
                                      ? "border-rose-300 bg-rose-100 text-rose-900"
                                      : st === "CONFIRMED_CLEAN" || st === "NO_MATCH"
                                        ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                                        : "border-slate-200 bg-slate-100 text-slate-600";
                                  return (
                                    <span
                                      key={`${prov.provider ?? "ti"}-${pIdx}`}
                                      title={prov.evidence ?? ""}
                                      className={`inline-flex items-center gap-1 rounded-lg border px-2 py-1 text-[10px] font-bold ${cls}`}
                                    >
                                      <span>{prov.provider}</span>
                                      <span className="opacity-75">· {st}</span>
                                    </span>
                                  );
                                })}
                              </div>
                            </div>
                          )}
                        </div>
                      ) : (
                        <div className="mt-2.5 flex items-center justify-between gap-3 rounded-xl border border-dashed border-slate-200 bg-slate-50/70 p-3 text-xs text-slate-600">
                          <span className="inline-flex items-center gap-1.5">
                            <Info className="h-4 w-4 text-slate-400" />
                            DNS, TLS handshake, RDAP age, redirect chain, and active threat feeds were
                            not executed in this Fast Path screening event.
                          </span>
                          <button
                            type="button"
                            onClick={() => onGoToScanner(selectedEvent.raw_url)}
                            className="shrink-0 rounded-lg bg-[#062116] px-2.5 py-1 text-[11px] font-bold text-white hover:brightness-110"
                          >
                            Run Deep Scan
                          </button>
                        </div>
                      )}
                    </div>

                    {/* 5. Multi-Layer Detection Breakdown & ML SHAP Feature Attribution */}
                    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
                      {layers.length > 0 && (
                        <div className="rounded-2xl border border-slate-200 bg-white p-4">
                          <h3 className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-[#062116]">
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
                            <span>Multi-Layer Threat Detectors</span>
                          </h3>
                          <ul className="mt-2.5 space-y-1.5">
                            {[...layers]
                              .sort((a, b) => {
                                const rank = (s?: string) => {
                                  const u = (s ?? "UNAVAILABLE").toUpperCase();
                                  if (u === "DETECTED" || u === "CRITICAL" || u === "BLOCKED") return 0;
                                  if (u === "WARNING" || u === "SUSPICIOUS") return 1;
                                  if (u === "PASSED" || u === "CLEAR") return 2;
                                  return 3;
                                };
                                return rank(a.status ?? a.verdict) - rank(b.status ?? b.verdict);
                              })
                              .slice(0, 6)
                              .map((ly, idx) => {
                                const lv = (ly.status ?? ly.verdict ?? "UNAVAILABLE").toUpperCase();
                                const badge =
                                  lv === "CRITICAL" || lv === "BLOCKED" || lv === "DETECTED"
                                    ? "bg-rose-100 text-rose-800"
                                    : lv === "WARNING" || lv === "SUSPICIOUS"
                                      ? "bg-amber-100 text-amber-900"
                                      : lv === "PASSED" || lv === "CLEAR"
                                        ? "bg-emerald-50 text-emerald-800"
                                        : "bg-slate-100 text-slate-600";
                                return (
                                  <li
                                    key={`${ly.layer ?? ly.label ?? "layer"}-${idx}`}
                                    className="rounded-xl border border-slate-100 bg-slate-50/60 px-2.5 py-2 text-[11px]"
                                  >
                                    <div className="flex items-center justify-between gap-2">
                                      <span className="font-bold text-[#062116]">
                                        {ly.label ?? friendlyFeatureName(String(ly.layer ?? "detector"))}
                                      </span>
                                      <span className={`rounded px-1.5 py-0.5 text-[10px] font-extrabold ${badge}`}>
                                        {lv}
                                      </span>
                                    </div>
                                    {ly.detail && (
                                      <p className="mt-0.5 text-[10px] text-slate-600">{ly.detail}</p>
                                    )}
                                  </li>
                                );
                              })}
                          </ul>
                        </div>
                      )}

                      <div
                        className={`rounded-2xl border border-slate-200 bg-white p-4 ${
                          layers.length === 0 ? "xl:col-span-2" : ""
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <h3 className="flex items-center gap-1.5 text-xs font-extrabold uppercase tracking-wider text-[#062116]">
                            <Database className="h-3.5 w-3.5 text-emerald-700" />
                            <span>ML Model Attribution (SHAP Drivers)</span>
                          </h3>
                          {selectedEvent.shap_explanation?.model_version && (
                            <span className="text-[10px] font-mono text-slate-400">
                              v{String(selectedEvent.shap_explanation.model_version)}
                            </span>
                          )}
                        </div>

                        {topFactors.length === 0 ? (
                          <div className="mt-3 rounded-xl border border-dashed border-slate-200 p-4 text-xs text-slate-500">
                            No SHAP attribution vector was attached to this event.
                          </div>
                        ) : (
                          <ul className="mt-2.5 space-y-2">
                            {topFactors.map((factor) => {
                              const val = Number(factor.contribution ?? 0);
                              const raises = val >= 0;
                              const pct = Math.min(
                                100,
                                Math.max(8, Math.round((Math.abs(val) / maxAbsContribution) * 100)),
                              );
                              return (
                                <li
                                  key={factor.feature}
                                  className="rounded-xl border border-slate-200/80 bg-slate-50/40 p-2.5"
                                >
                                  <div className="flex items-center justify-between gap-2 text-xs">
                                    <div className="min-w-0">
                                      <span className="font-bold text-[#062116]">
                                        {friendlyFeatureName(factor.feature)}
                                      </span>
                                      {typeof factor.value === "number" && (
                                        <span className="ml-1.5 font-mono text-[10px] text-slate-500">
                                          (val: {Number.isInteger(factor.value) ? factor.value : factor.value.toFixed(2)})
                                        </span>
                                      )}
                                    </div>
                                    <span
                                      className={`inline-flex shrink-0 items-center gap-0.5 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                                        raises
                                          ? "bg-rose-50 text-rose-700"
                                          : "bg-emerald-50 text-emerald-700"
                                      }`}
                                    >
                                      {raises ? (
                                        <>
                                          <ArrowUpRight className="h-3 w-3" /> +{val.toFixed(3)}
                                        </>
                                      ) : (
                                        <>
                                          <ArrowDownRight className="h-3 w-3" /> {val.toFixed(3)}
                                        </>
                                      )}
                                    </span>
                                  </div>
                                  {factor.label && factor.label !== factor.feature && (
                                    <p className="mt-0.5 text-[10px] text-slate-500">{factor.label}</p>
                                  )}
                                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200/80">
                                    <div
                                      className={`h-full rounded-full ${
                                        raises ? "bg-rose-500" : "bg-emerald-500"
                                      }`}
                                      style={{ width: `${String(pct)}%` }}
                                    />
                                  </div>
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </div>
                    </div>

                    {/* 6. Cryptographic Audit Trail Footer */}
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl border border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] text-slate-600">
                      <div className="flex flex-wrap items-center gap-3 font-mono">
                        <span>Trace: {selectedEvent.trace_id}</span>
                        <span>Scan: {selectedEvent.scan_id.slice(0, 13)}</span>
                        <span title={selectedEvent.url_hash}>
                          SHA-256: {selectedEvent.url_hash.slice(0, 12)}…
                        </span>
                        {typeof ed.latency_ms === "number" && (
                          <span>Latency: {Math.round(ed.latency_ms)} ms</span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <span>{exactUtcTime(selectedEvent.occurred_at)}</span>
                        <ExternalLink className="h-3 w-3 text-slate-400" />
                      </div>
                    </div>
                  </div>
                );
              })()
            )}
          </section>
        </div>
      )}

      {/* Browser Extension Setup Card */}
      <section className="editorial-card p-6">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3.5">
            <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl bg-[#062116] text-[#e5c97b]">
              <Chrome className="h-5 w-5" />
            </span>
            <div>
              <h3 className="text-base font-extrabold text-[#062116]">
                GuardURL Browser Web Shield (Pre-Click Protection)
              </h3>
              <p className="mt-0.5 max-w-2xl text-xs text-slate-600">
                Protect every employee before dangerous websites ever load in Chrome or Edge. Open
                your browser extensions settings, load the GuardURL Browser Shield folder, and paste
                your Workspace Access Key from <strong>Plans &amp; Keys</strong>.
              </p>
            </div>
          </div>
          <div className="rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 font-mono text-xs text-slate-700">
            apps/browser-extension
          </div>
        </div>
      </section>
    </div>
  );
}
