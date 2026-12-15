"use client";

import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  CheckCircle2,
  Chrome,
  KeyRound,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { AuthSessionResponse } from "@/types/workbench";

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

const FEATURE_LABELS: Record<string, string> = {
  url_length: "Overall Link Length",
  host_length: "Website Name Length",
  path_length: "Page Path Length",
  query_length: "Link Parameter Length",
  digit_ratio: "Number Density in Address",
  letter_ratio: "Letter Ratio in Address",
  special_char_count: "Unusual Punctuation Count",
  host_entropy: "Randomness of Website Name",
  path_entropy: "Randomness of Page Path",
  subdomain_depth: "Subdomain Nesting Depth",
  tld_category: "Top-Level Domain Reputation Tier",
  is_ip_host: "Direct Numeric IP Hosting",
  is_punycode: "Lookalike International Characters",
  has_at_symbol: "Hidden Redirect '@' Symbol",
  has_explicit_port: "Explicit Network Port in Address",
  has_double_slash_path: "Nested Redirect Slashes",
  suspicious_keyword_count: "Credential / Account Bait Keywords",
  brand_in_subdomain_or_path: "Known Brand Name Outside Official Domain",
  hyphen_count: "Hyphen Count in Website Name",
  is_shortener: "Shortened Redirect Link",
  longest_token_length: "Longest Unbroken Address Segment",
  path_depth: "Folder Depth in Page Path",
  query_param_count: "Tracking / Query Parameter Count",
  hex_encoding_ratio: "Obfuscated Character Encoding",
  https_scheme: "Encrypted HTTPS Connection",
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
  const diffSec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${String(diffSec)}s ago`;
  const mins = Math.round(diffSec / 60);
  if (mins < 60) return `${String(mins)}m ago`;
  return `${String(Math.round(mins / 60))}h ago`;
}

function verdictMeta(verdict: LiveVerdictEvent["verdict"]): {
  label: string;
  pill: string;
  filterKey: "BLOCK" | "WARN" | "SAFE";
} {
  if (verdict === "PHISHING" || verdict === "MALICIOUS") {
    return {
      label: verdict === "PHISHING" ? "Phishing Blocked" : "Threat Blocked",
      pill: "border-rose-200 bg-rose-50 text-rose-700",
      filterKey: "BLOCK",
    };
  }
  if (verdict === "SUSPICIOUS" || verdict === "UNKNOWN") {
    return {
      label: "Needs Review",
      pill: "border-amber-200 bg-amber-50 text-amber-800",
      filterKey: "WARN",
    };
  }
  return {
    label: "Verified Safe",
    pill: "border-emerald-200 bg-emerald-50 text-emerald-700",
    filterKey: "SAFE",
  };
}

interface LiveThreatFeedViewProps {
  session: AuthSessionResponse | null;
  onOpenAuth: () => void;
  onGoToScanner: () => void;
}

export function LiveThreatFeedView({
  session,
  onOpenAuth,
  onGoToScanner,
}: LiveThreatFeedViewProps) {
  const [events, setEvents] = useState<LiveVerdictEvent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<"ALL" | "BLOCK" | "WARN" | "SAFE">("ALL");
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
          if (first && !selectedId) {
            setSelectedId(first.event_id);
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
          const deduped = prev.filter((item) => item.event_id !== ev.event_id);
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

  const filteredEvents = useMemo(() => {
    if (filter === "ALL") return events;
    return events.filter((ev) => verdictMeta(ev.verdict).filterKey === filter);
  }, [events, filter]);

  const selectedEvent = useMemo(() => {
    return (
      filteredEvents.find((ev) => ev.event_id === selectedId) ??
      filteredEvents[0] ??
      null
    );
  }, [filteredEvents, selectedId]);

  const topFactors = useMemo(() => {
    const raw = selectedEvent?.shap_explanation?.top_features ?? [];
    return raw.slice(0, 8);
  }, [selectedEvent]);

  const maxAbsContribution = useMemo(() => {
    return Math.max(
      0.01,
      ...topFactors.map((f) => Math.abs(Number(f.contribution ?? 0))),
    );
  }, [topFactors]);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <section className="rounded-3xl border border-[#c9a24d]/25 bg-gradient-to-br from-[#041b12] via-[#062a1c] to-[#0b3c28] p-6 text-white shadow-xl sm:p-8">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-[#e5c97b]/35 bg-white/10 px-3 py-1 text-xs font-semibold text-[#f3dfb0]">
              <Radio className="h-3.5 w-3.5" />
              <span>Workspace Real-Time Protection Stream</span>
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight sm:text-3xl">
              Live Organization Threat Feed
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm text-emerald-100/90">
              Watch every checked website appear instantly across your workspace — isolated to your
              organization with clear reasons behind every decision.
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
          {/* Left: Incoming Live Feed List */}
          <section className="editorial-card p-5 lg:col-span-6">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3.5">
              <div>
                <h2 className="text-base font-extrabold text-[#062116]">Incoming Link Verdicts</h2>
                <p className="text-xs text-slate-500">
                  {String(filteredEvents.length)} {filteredEvents.length === 1 ? "event" : "events"} in
                  your workspace stream
                </p>
              </div>
              <div className="flex items-center gap-1 rounded-xl bg-slate-100 p-1 text-xs font-semibold">
                {(
                  [
                    ["ALL", "All"],
                    ["BLOCK", "Blocked"],
                    ["WARN", "Review"],
                    ["SAFE", "Safe"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setFilter(key)}
                    className={`rounded-lg px-2.5 py-1 transition ${
                      filter === key
                        ? "bg-[#062116] text-white shadow-sm"
                        : "text-slate-600 hover:text-[#062116]"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {filteredEvents.length === 0 ? (
              <div className="py-12 text-center">
                <Sparkles className="mx-auto h-8 w-8 text-emerald-700/60" />
                <div className="mt-2 text-sm font-bold text-[#062116]">
                  Waiting for your first live check
                </div>
                <p className="mx-auto mt-1 max-w-sm text-xs text-slate-500">
                  Scan any link in the URL Scanner or browse with the GuardURL extension — results
                  will appear here immediately.
                </p>
                <button
                  type="button"
                  onClick={onGoToScanner}
                  className="mt-4 rounded-xl bg-[#062116] px-4 py-2 text-xs font-bold text-white hover:bg-[#0c3a26]"
                >
                  Open URL Scanner
                </button>
              </div>
            ) : (
              <ul className="mt-3 max-h-[460px] space-y-2 overflow-y-auto pr-1">
                {filteredEvents.map((ev) => {
                  const meta = verdictMeta(ev.verdict);
                  const active = selectedEvent?.event_id === ev.event_id;
                  const score100 = Math.round(ev.risk_score * 100);
                  return (
                    <li key={ev.event_id}>
                      <button
                        type="button"
                        onClick={() => setSelectedId(ev.event_id)}
                        className={`w-full rounded-2xl border p-3.5 text-left transition ${
                          active
                            ? "border-emerald-700 bg-emerald-50/60 shadow-sm"
                            : "border-slate-200/80 bg-white hover:border-emerald-300"
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-sm font-extrabold text-[#062116]">
                              {ev.normalized_host}
                            </div>
                            <div className="mt-0.5 truncate text-xs text-slate-500">
                              {ev.raw_url}
                            </div>
                          </div>
                          <span
                            className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${meta.pill}`}
                          >
                            {meta.label}
                          </span>
                        </div>
                        <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                          <span>
                            Risk Index: <strong className="text-[#062116]">{score100} / 100</strong>
                            {ev.matched_brand ? ` · Impersonates ${ev.matched_brand}` : ""}
                          </span>
                          <span>{relativeTime(ev.occurred_at)}</span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {/* Right: Explainability / Risk Factor Breakdown */}
          <section className="editorial-card p-5 lg:col-span-6">
            <div className="border-b border-slate-100 pb-3.5">
              <h2 className="text-base font-extrabold text-[#062116]">
                Why GuardURL Made This Decision
              </h2>
              <p className="text-xs text-slate-500">
                Top signals that pushed the risk score higher or lower for the selected link.
              </p>
            </div>

            {!selectedEvent ? (
              <div className="py-12 text-center text-xs text-slate-500">
                Select any live event on the left to inspect its factor breakdown.
              </div>
            ) : (
              <div className="mt-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-slate-50/70 p-4">
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-semibold text-slate-500">Selected Website</div>
                    <div className="truncate text-base font-extrabold text-[#062116]">
                      {selectedEvent.normalized_host}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {selectedEvent.verdict === "BENIGN" ? (
                      <ShieldCheck className="h-6 w-6 text-emerald-600" />
                    ) : selectedEvent.verdict === "SUSPICIOUS" ||
                      selectedEvent.verdict === "UNKNOWN" ? (
                      <AlertTriangle className="h-6 w-6 text-amber-600" />
                    ) : (
                      <ShieldAlert className="h-6 w-6 text-rose-600" />
                    )}
                    <div className="text-right">
                      <div className="text-lg font-extrabold leading-none text-[#062116]">
                        {Math.round(selectedEvent.risk_score * 100)} / 100
                      </div>
                      <div className="text-[11px] font-semibold text-slate-500">
                        {verdictMeta(selectedEvent.verdict).label}
                      </div>
                    </div>
                  </div>
                </div>

                {topFactors.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-200 p-4 text-xs text-slate-500">
                    No detailed factor breakdown was attached to this event.
                  </div>
                ) : (
                  <ul className="space-y-2.5">
                    {topFactors.map((factor) => {
                      const val = Number(factor.contribution ?? 0);
                      const raises = val >= 0;
                      const pct = Math.min(100, Math.max(8, Math.round((Math.abs(val) / maxAbsContribution) * 100)));
                      return (
                        <li
                          key={factor.feature}
                          className="rounded-xl border border-slate-200/80 bg-white p-3"
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="font-bold text-[#062116]">
                              {friendlyFeatureName(factor.feature)}
                            </span>
                            <span
                              className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-bold ${
                                raises
                                  ? "bg-rose-50 text-rose-700"
                                  : "bg-emerald-50 text-emerald-700"
                              }`}
                            >
                              {raises ? (
                                <>
                                  <ArrowUpRight className="h-3 w-3" /> Raised Risk
                                </>
                              ) : (
                                <>
                                  <ArrowDownRight className="h-3 w-3" /> Lowered Risk
                                </>
                              )}
                            </span>
                          </div>
                          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                            <div
                              className={`h-full rounded-full ${raises ? "bg-rose-500" : "bg-emerald-500"}`}
                              style={{ width: `${String(pct)}%` }}
                            />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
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
                Protect every employee before dangerous websites ever load in Chrome or Edge. Open your
                browser extensions settings, load the GuardURL Browser Shield folder, and paste your
                Workspace Access Key from <strong>Plans &amp; Keys</strong>.
              </p>
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-2 text-xs font-semibold text-emerald-800">
            <CheckCircle2 className="h-4 w-4 text-emerald-600" />
            <span>Ready to load unpacked</span>
          </div>
        </div>
      </section>
    </div>
  );
}
