"use client";

import { useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Globe2,
  Info,
  Loader2,
  Microscope,
  ShieldAlert,
  ShieldCheck,
  Lock,
} from "lucide-react";

interface Signal {
  id: string;
  severity: "high" | "medium" | "info" | "positive";
  title: string;
  detail: string;
}

interface DeepScanResponse {
  host: string;
  fast_path_score: number;
  enrichment: {
    dns: { status: string; address_count?: number; reason?: string };
    tls: {
      status: string;
      verified?: boolean;
      issuer?: string | null;
      days_remaining?: number;
      cert_age_days?: number;
      verify_error?: string;
    };
    whois: {
      status: string;
      registrar?: string | null;
      created?: string;
      domain_age_days?: number;
    };
    signals: Signal[];
  };
  final_verdict: "BENIGN" | "SUSPICIOUS" | "PHISHING" | "MALICIOUS" | "UNKNOWN";
  final_risk_score: number;
  page_capture: { status: string; reason: string };
  analysis_ms: number;
}

const VERDICT_COPY: Record<
  DeepScanResponse["final_verdict"],
  { title: string; blurb: string; tone: string; Icon: typeof ShieldCheck }
> = {
  BENIGN: {
    title: "Looks safe after a deeper check",
    blurb: "The website's history and security setup match a trustworthy site.",
    tone: "border-emerald-200 bg-emerald-50 text-emerald-900",
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    title: "Proceed with caution",
    blurb: "Some signals look unusual. Avoid entering passwords or payment details.",
    tone: "border-amber-200 bg-amber-50 text-amber-900",
    Icon: AlertTriangle,
  },
  PHISHING: {
    title: "Likely a phishing website",
    blurb: "This site shows strong signs of impersonating a trusted service.",
    tone: "border-rose-200 bg-rose-50 text-rose-900",
    Icon: ShieldAlert,
  },
  MALICIOUS: {
    title: "Dangerous website",
    blurb: "Do not open this link. It should be blocked for your whole team.",
    tone: "border-rose-300 bg-rose-100 text-rose-950",
    Icon: ShieldAlert,
  },
  UNKNOWN: {
    title: "Could not be confirmed",
    blurb: "Not enough information was available to reach a confident decision.",
    tone: "border-slate-200 bg-slate-50 text-slate-800",
    Icon: Info,
  },
};

const SEVERITY_STYLE: Record<Signal["severity"], { label: string; chip: string }> = {
  high: { label: "High concern", chip: "bg-rose-100 text-rose-700 border-rose-200" },
  medium: { label: "Worth noting", chip: "bg-amber-100 text-amber-800 border-amber-200" },
  info: { label: "For your information", chip: "bg-slate-100 text-slate-600 border-slate-200" },
  positive: { label: "Reassuring", chip: "bg-emerald-100 text-emerald-700 border-emerald-200" },
};

function ageText(days?: number): string {
  if (days === undefined) return "Not published";
  if (days < 60) return `${String(days)} ${days === 1 ? "day" : "days"} old`;
  if (days < 730) return `${String(Math.round(days / 30))} months old`;
  return `${String(Math.floor(days / 365))} years old`;
}

export function DeepAnalysisPanel({
  url,
  quickScore,
  accessToken,
}: {
  url: string;
  quickScore: number;
  accessToken?: string | null;
}) {
  const [state, setState] = useState<"idle" | "running" | "done" | "error">("idle");
  const [data, setData] = useState<DeepScanResponse | null>(null);
  const [errorDetail, setErrorDetail] = useState<string | null>(null);

  const run = async () => {
    setState("running");
    setErrorDetail(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (accessToken) {
        headers.Authorization = `Bearer ${accessToken}`;
      }
      const res = await fetch("/api/v1/deep-scan", {
        method: "POST",
        headers,
        body: JSON.stringify({ url }),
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
      setData((await res.json()) as DeepScanResponse);
      setState("done");
    } catch {
      setErrorDetail(
        "Could not run the live lookup right now — verify your connection or session and try again.",
      );
      setState("error");
    }
  };

  const copy = data ? VERDICT_COPY[data.final_verdict] : null;
  const tls = data?.enrichment.tls;
  const who = data?.enrichment.whois;

  return (
    <section className="editorial-card p-5 sm:p-7" aria-live="polite">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl bg-emerald-900 text-amber-200">
            <Microscope className="h-5 w-5" />
          </span>
          <div>
            <h3 className="text-lg font-extrabold text-[#062116]">Deep Analysis</h3>
            <p className="mt-0.5 max-w-xl text-sm text-slate-600">
              Looks up who registered the website, how old it is and whether its security
              certificate can be trusted — without ever opening the page.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void run()}
          disabled={state === "running"}
          className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#0a3a28] px-5 py-2.5 text-sm font-bold text-white shadow-sm transition hover:bg-[#062116] disabled:opacity-60"
        >
          {state === "running" ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" /> Analysing…
            </>
          ) : state === "done" ? (
            "Run again"
          ) : (
            "Run Deep Analysis"
          )}
        </button>
      </div>

      {state === "error" && (
        <div className="mt-4 rounded-xl border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900">
          {errorDetail ??
            "Deep analysis is temporarily unavailable. Your quick result above is still valid — please try again in a moment."}
        </div>
      )}

      {state === "done" && data && copy && tls && who && (
        <div className="mt-5 space-y-4">
          <div className={`flex flex-col gap-3 rounded-2xl border p-4 sm:flex-row sm:items-center ${copy.tone}`}>
            <copy.Icon className="h-8 w-8 shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="text-base font-extrabold">{copy.title}</div>
              <div className="text-sm opacity-90">{copy.blurb}</div>
            </div>
            <div className="text-left text-xs font-semibold sm:text-right">
              <div>
                Quick check <span className="text-base font-extrabold">{Math.round(quickScore * 100)}</span>
                <span className="opacity-70"> / 100</span>
              </div>
              <div>
                After deep check{" "}
                <span className="text-base font-extrabold">{Math.round(data.final_risk_score * 100)}</span>
                <span className="opacity-70"> / 100</span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <CalendarClock className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                Website age
              </div>
              <div className="font-extrabold text-[#062116]">{ageText(who.domain_age_days)}</div>
              <div className="mt-0.5 break-words text-xs text-slate-500">
                {who.created ? `Registered ${who.created}` : "Registration date not published"}
                {who.registrar ? ` · ${who.registrar}` : ""}
              </div>
            </div>
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <Lock className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                Security certificate
              </div>
              <div className="font-extrabold text-[#062116]">
                {tls.status !== "ok"
                  ? "Not available"
                  : tls.verified
                    ? "Trusted"
                    : "Not trusted"}
              </div>
              <div className="mt-0.5 break-words text-xs text-slate-500">
                {tls.status !== "ok"
                  ? "The site did not offer a secure connection."
                  : tls.verified
                    ? `Issued by ${tls.issuer ?? "a recognised authority"} · ${String(tls.days_remaining ?? 0)} days left`
                    : (tls.verify_error ?? "Browsers would show a warning.")}
              </div>
            </div>
            <div className="min-w-0 rounded-2xl border border-slate-200 bg-white p-4">
              <Globe2 className="h-5 w-5 text-emerald-700" />
              <div className="mt-2 text-[11px] font-bold uppercase tracking-wide text-slate-400">
                Hosting
              </div>
              <div className="font-extrabold text-[#062116]">
                {data.enrichment.dns.status === "ok"
                  ? "Public website"
                  : data.enrichment.dns.status === "blocked"
                    ? "Private network"
                    : "Does not exist"}
              </div>
              <div className="mt-0.5 break-words text-xs text-slate-500">{data.host}</div>
            </div>
          </div>

          {data.enrichment.signals.length > 0 && (
            <div>
              <div className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                What we found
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

          <div className="flex items-start gap-2 rounded-xl border border-dashed border-slate-300 bg-slate-50 p-3 text-xs text-slate-600">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
            <span>
              Page screenshot and look-alike brand matching are not switched on in this
              installation, so they were not part of this result. Completed in{" "}
              {(data.analysis_ms / 1000).toFixed(1)}s.
            </span>
          </div>
        </div>
      )}
    </section>
  );
}
