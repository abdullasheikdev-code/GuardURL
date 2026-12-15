"use client";

import { useEffect, useState } from "react";
import {
  AlertTriangle,
  Download,
  Files,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { AuthSessionModal } from "@/components/AuthSessionModal";
import { Navbar } from "@/components/Navbar";
import { SiteFooter } from "@/components/SiteFooter";
import {
  bootstrapOrRestoreSession,
  clearActiveSession,
  saveActiveSession,
} from "@/lib/authSession";
import type { AuthSessionResponse } from "@/types/workbench";

interface BatchResultRow {
  index: number;
  normalized_url: string;
  normalized_host: string;
  url_hash: string;
  redirect_unwrapped?: boolean;
  wrapper_host?: string | null;
  verdict: "ALLOW" | "UNCERTAIN_SLOW_PATH" | "BLOCK";
  calibrated_prob: number;
  raw_onnx_prob: number;
}

interface BatchResponse {
  count: number;
  errors: Array<{ index: number; error: string }>;
  results: BatchResultRow[];
  total_ms: number;
}

const SAMPLE_CAMPAIGN_URLS = [
  "https://docs.python.org/3/library/urllib.parse.html",
  "http://paypal.verify-account-01.xyz/login/update?session=88412",
  "http://198.51.100.24:8443/account/verify",
  "https://github.com/fastapi/fastapi",
  "https://xn--pple-login-21.xyz/account/secure/update?id=11",
  "https://stripe.com/docs/api",
  "http://microsoft-365-auth-confirm.top/signin",
  "https://www.wikipedia.org/wiki/Phishing",
].join("\n");

export default function BulkAuditPage() {
  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [rateLimitRemaining, setRateLimitRemaining] = useState<number | null>(null);
  const [protectionOnline, setProtectionOnline] = useState<boolean>(false);

  const [rawInput, setRawInput] = useState<string>(SAMPLE_CAMPAIGN_URLS);
  const [running, setRunning] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [batchResult, setBatchResult] = useState<BatchResponse | null>(null);

  useEffect(() => {
    void bootstrapOrRestoreSession().then(({ session: restored }) => {
      if (restored) {
        setSession(restored);
        setRateLimitRemaining(restored.principal.rate_limit_rpm);
        setProtectionOnline(true);
      }
    });
  }, []);

  const runBatchAudit = async () => {
    const urls = rawInput
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) =>
        /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(line)
          ? line
          : `https://${line.replace(/^\/+/, "")}`,
      )
      .slice(0, 128);
    if (urls.length === 0) {
      setErrorMsg("Paste at least one website address to scan.");
      return;
    }
    if (!session?.access_token) {
      setAuthModalOpen(true);
      return;
    }
    setRunning(true);
    setErrorMsg(null);
    try {
      const headers = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      };
      let res = await fetch("/gateway/api/v1/scans/batch", {
        method: "POST",
        headers,
        body: JSON.stringify({ urls }),
      });
      if (res.status >= 500) {
        res = await fetch("/fastpath/v1/scan/batch", {
          method: "POST",
          headers,
          body: JSON.stringify({ urls }),
        });
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(
          res.status === 403
            ? "Your Read-Only Viewer role cannot run bulk scans. Switch to Analyst or Admin."
            : (body.detail ?? `Bulk scan returned HTTP ${String(res.status)}`),
        );
      }
      setBatchResult((await res.json()) as BatchResponse);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Unable to complete bulk check.");
    } finally {
      setRunning(false);
    }
  };

  const downloadCsv = () => {
    if (!batchResult) return;
    const rows = [
      ["Host", "URL", "Decision", "Risk Score (0-100)"].join(","),
      ...batchResult.results.map((r) =>
        [
          `"${r.normalized_host.replace(/"/g, '""')}"`,
          `"${r.normalized_url.replace(/"/g, '""')}"`,
          r.verdict === "BLOCK" ? "Blocked" : r.verdict === "UNCERTAIN_SLOW_PATH" ? "Needs Review" : "Safe",
          String(Math.round(r.calibrated_prob * 100)),
        ].join(","),
      ),
    ];
    const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "guardurl-bulk-audit.csv";
    link.click();
    URL.revokeObjectURL(url);
  };

  const blockedCount =
    batchResult?.results.filter((r) => r.verdict === "BLOCK").length ?? 0;
  const reviewCount =
    batchResult?.results.filter((r) => r.verdict === "UNCERTAIN_SLOW_PATH").length ?? 0;
  const safeCount =
    batchResult?.results.filter((r) => r.verdict === "ALLOW").length ?? 0;

  return (
    <div className="min-h-screen flex flex-col">
      <Navbar
        activeTab="batch"
        protectionOnline={protectionOnline}
        session={session}
        rateLimitRemaining={rateLimitRemaining}
        onOpenAuth={() => setAuthModalOpen(true)}
      />

      <AuthSessionModal
        open={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        session={session}
        onAuthenticated={(newSess) => {
          saveActiveSession(newSess);
          setSession(newSess);
          setRateLimitRemaining(newSess.principal.rate_limit_rpm);
          setProtectionOnline(true);
        }}
        onSignOut={() => {
          clearActiveSession();
          setSession(null);
          setRateLimitRemaining(null);
        }}
      />

      <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <section className="rounded-3xl border border-[#c9a24d]/25 bg-gradient-to-br from-[#041b12] via-[#062a1c] to-[#0b3c28] p-6 text-white shadow-xl sm:p-8">
          <span className="luxury-gold-badge">Campaign &amp; Spreadsheet Screening</span>
          <h1 className="mt-2.5 text-2xl font-extrabold tracking-tight sm:text-3xl">
            Bulk Link Security Auditor
          </h1>
          <p className="mt-1 max-w-2xl text-sm text-emerald-100/85">
            Inspect up to 128 website links from emails, partner lists, or customer reports in a
            single fast pass and export a clean safety report.
          </p>
        </section>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <section className="editorial-card p-6 lg:col-span-5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                <Files className="h-4 w-4 text-emerald-700" />
                <span>Paste Links (One Per Line)</span>
              </h2>
              <button
                type="button"
                onClick={() => setRawInput(SAMPLE_CAMPAIGN_URLS)}
                className="inline-flex items-center gap-1 text-xs font-bold text-emerald-700 hover:underline"
              >
                <Sparkles className="h-3.5 w-3.5 text-[#b38422]" />
                <span>Load Sample Mix</span>
              </button>
            </div>

            <textarea
              rows={11}
              value={rawInput}
              onChange={(e) => setRawInput(e.target.value)}
              placeholder="https://example.com&#10;http://verify-login-alert.xyz"
              className="mt-3 w-full rounded-2xl border border-slate-200 bg-slate-50/60 p-3.5 font-mono text-xs text-slate-900 focus:border-emerald-700 focus:bg-white focus:outline-none"
            />

            <button
              type="button"
              disabled={running}
              onClick={() => void runBatchAudit()}
              className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-[#062116] py-3 text-sm font-bold text-white shadow-sm hover:bg-[#0d3b26] disabled:opacity-60"
            >
              {running ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" /> Auditing Links…
                </>
              ) : (
                <>
                  <Play className="h-4 w-4 text-[#e5c97b]" /> Run Bulk Security Audit
                </>
              )}
            </button>

            {errorMsg && (
              <div className="mt-3 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs font-medium text-rose-800">
                {errorMsg}
              </div>
            )}
          </section>

          <section className="editorial-card p-6 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
              <div>
                <h2 className="text-base font-extrabold text-[#062116]">Audit Summary</h2>
                <p className="text-xs text-slate-500">
                  {batchResult
                    ? `Checked ${String(batchResult.count)} links in ${batchResult.total_ms.toFixed(1)} ms`
                    : "Run a bulk check to inspect safety verdicts and export CSV results."}
                </p>
              </div>
              {batchResult && (
                <button
                  type="button"
                  onClick={downloadCsv}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs font-bold text-[#062116] hover:bg-emerald-100"
                >
                  <Download className="h-3.5 w-3.5 text-emerald-700" />
                  <span>Export CSV Report</span>
                </button>
              )}
            </div>

            {batchResult ? (
              <div className="mt-4 space-y-4">
                <div className="grid grid-cols-3 gap-3 text-center text-xs">
                  <div className="rounded-2xl border border-rose-200 bg-rose-50 p-3">
                    <div className="text-xl font-extrabold text-rose-700">{String(blockedCount)}</div>
                    <div className="font-semibold text-rose-800">Threats Blocked</div>
                  </div>
                  <div className="rounded-2xl border border-amber-200 bg-amber-50 p-3">
                    <div className="text-xl font-extrabold text-amber-800">{String(reviewCount)}</div>
                    <div className="font-semibold text-amber-900">Needs Review</div>
                  </div>
                  <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-3">
                    <div className="text-xl font-extrabold text-emerald-700">{String(safeCount)}</div>
                    <div className="font-semibold text-emerald-800">Verified Safe</div>
                  </div>
                </div>

                <ul className="max-h-[420px] space-y-2 overflow-y-auto pr-1">
                  {batchResult.results.map((item) => {
                    const score = Math.round(item.calibrated_prob * 100);
                    return (
                      <li
                        key={`${item.url_hash}-${String(item.index)}`}
                        className="flex items-center justify-between gap-3 rounded-2xl border border-slate-200/80 bg-white p-3.5 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate font-extrabold text-[#062116]">
                              {item.normalized_host}
                            </span>
                            {item.redirect_unwrapped && item.wrapper_host && (
                              <span className="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-bold text-indigo-900">
                                Redirect Unwrapped: {item.wrapper_host} -&gt; {item.normalized_host}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-slate-500">{item.normalized_url}</div>
                        </div>
                        <div className="flex shrink-0 items-center gap-3">
                          <span className="font-mono font-bold text-[#062116]">
                            {String(score)} / 100
                          </span>
                          {item.verdict === "BLOCK" ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-1 font-bold text-rose-700">
                              <ShieldAlert className="h-3.5 w-3.5" /> Blocked
                            </span>
                          ) : item.verdict === "UNCERTAIN_SLOW_PATH" ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-amber-50 px-2.5 py-1 font-bold text-amber-800">
                              <AlertTriangle className="h-3.5 w-3.5" /> Review
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-1 font-bold text-emerald-700">
                              <ShieldCheck className="h-3.5 w-3.5" /> Safe
                            </span>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : (
              <div className="py-16 text-center text-xs text-slate-500">
                Paste any set of links on the left and click <strong>Run Bulk Security Audit</strong>.
              </div>
            )}
          </section>
        </div>
      </main>

      <SiteFooter />
    </div>
  );
}
