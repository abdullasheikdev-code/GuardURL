"use client";

import { useEffect, useState } from "react";
import {
  BookOpen,
  Bot,
  CheckCircle2,
  KeyRound,
  Link2,
  Loader2,
  Send,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { AuthSessionResponse } from "@/types/workbench";

interface CopilotCitation {
  technique_id: string;
  title: string;
  relevance: number;
  summary: string;
}

interface CopilotResponse {
  advisory_only: boolean;
  overrides_verdict: boolean;
  intent: string;
  headline: string;
  plain_answer: string;
  recommended_checklist: string[];
  citations: CopilotCitation[];
  tenant_history: {
    source: string;
    matches: Array<{
      scan_id: string;
      host: string;
      verdict: string;
      risk_score: number;
      created_at: string;
    }>;
  };
  graph_trace: string[];
}

interface PlaybookItem {
  doc_id: string;
  technique_id: string;
  title: string;
  summary: string;
  recommended_steps: string[];
}

const STARTER_PROMPTS = [
  {
    label: "Investigate Fake PayPal Link",
    question: "Why was this PayPal login verification link blocked and what should we do?",
    url: "http://paypal.verify-account-01.xyz/login/update?session=88412",
    verdict: "PHISHING",
    risk: 0.99,
    signals: ["Impersonated Brand", "Credential Prompt Keywords", "Newly Registered Extension"],
  },
  {
    label: "Draft Employee Phishing Notice",
    question: "Draft a clear team email alert warning employees not to open fake invoice portals.",
    url: "http://secure-invoice-billing-09.top/auth",
    verdict: "PHISHING",
    risk: 0.92,
    signals: ["Suspicious Top-Level Domain", "Login Bait"],
  },
  {
    label: "Someone Clicked a Bad Link",
    question: "An employee clicked a suspicious link and typed their password — what steps do we take now?",
    url: "",
    verdict: "",
    risk: undefined,
    signals: [],
  },
  {
    label: "How Lookalike Domains Work",
    question: "How do attackers disguise lookalike links using punycode or hidden subdomains?",
    url: "",
    verdict: "",
    risk: undefined,
    signals: [],
  },
];

interface SecurityCopilotViewProps {
  session: AuthSessionResponse | null;
  onOpenAuth: () => void;
}

export function SecurityCopilotView({ session, onOpenAuth }: SecurityCopilotViewProps) {
  const [question, setQuestion] = useState<string>(STARTER_PROMPTS[0]?.question ?? "");
  const [targetUrl, setTargetUrl] = useState<string>(STARTER_PROMPTS[0]?.url ?? "");
  const [asking, setAsking] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [response, setResponse] = useState<CopilotResponse | null>(null);
  const [playbooks, setPlaybooks] = useState<PlaybookItem[]>([]);

  useEffect(() => {
    if (!session?.access_token) {
      setPlaybooks([]);
      return;
    }
    let cancelled = false;
    void fetch("/copilot/v1/copilot/playbooks", {
      headers: { Authorization: `Bearer ${session.access_token}` },
    })
      .then(async (res) => {
        if (!res.ok) return;
        const json = (await res.json()) as { playbooks?: PlaybookItem[] };
        if (!cancelled && json.playbooks) {
          setPlaybooks(json.playbooks);
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [session?.access_token]);

  const askCopilot = async (opts?: {
    customQuestion?: string;
    customUrl?: string;
    verdict?: string;
    riskScore?: number;
    signals?: string[];
  }) => {
    if (!session?.access_token) return;
    const finalQuestion = (opts?.customQuestion ?? question).trim();
    if (!finalQuestion) return;

    setAsking(true);
    setErrorMsg(null);
    try {
      const payload: Record<string, unknown> = {
        question: finalQuestion,
        signals: opts?.signals ?? [],
      };
      const cleanUrl = (opts?.customUrl ?? targetUrl).trim();
      if (cleanUrl) payload.target_url = cleanUrl;
      if (opts?.verdict) payload.verdict = opts.verdict;
      if (typeof opts?.riskScore === "number") payload.risk_score = opts.riskScore;

      const res = await fetch("/copilot/v1/copilot/ask", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        throw new Error(body.detail ?? `Copilot returned HTTP ${String(res.status)}`);
      }
      setResponse((await res.json()) as CopilotResponse);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Security Copilot service is temporarily unreachable.",
      );
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="rounded-3xl border border-[#c9a24d]/25 bg-gradient-to-br from-[#041b12] via-[#062a1c] to-[#0b3c28] p-6 text-white shadow-xl sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="luxury-gold-badge">Plain-English Security Advisor</span>
            <h1 className="mt-2.5 text-2xl font-extrabold tracking-tight sm:text-3xl">
              GuardURL AI Security Copilot
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-emerald-100/85">
              Ask questions in plain English about suspicious links, phishing tactics, or incident
              steps — backed by verified threat intelligence without ever overriding automated protection.
            </p>
          </div>
          <div className="inline-flex items-center gap-2 rounded-xl border border-emerald-400/30 bg-emerald-500/15 px-3.5 py-2 text-xs font-bold text-emerald-100">
            <ShieldCheck className="h-4 w-4 text-[#e5c97b]" />
            <span>Advisory Only · Never Overrides Policies</span>
          </div>
        </div>
      </section>

      {!session ? (
        <section className="editorial-card p-8 text-center">
          <KeyRound className="mx-auto h-10 w-10 text-emerald-800" />
          <h2 className="mt-3 text-lg font-extrabold text-[#062116]">
            Sign in to consult your Workspace AI Copilot
          </h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-600">
            Security Copilot queries threat intelligence and checks only your organization&apos;s own
            protected history.
          </p>
          <button
            type="button"
            onClick={onOpenAuth}
            className="mt-5 inline-flex items-center gap-2 rounded-xl bg-[#062116] px-5 py-2.5 text-sm font-bold text-white hover:bg-[#0c3a26]"
          >
            Sign In to Continue
          </button>
        </section>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Interactive Ask + Answer */}
          <div className="space-y-5 lg:col-span-8">
            <section className="editorial-card p-6">
              <div className="flex flex-wrap gap-2">
                {STARTER_PROMPTS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => {
                      setQuestion(preset.question);
                      setTargetUrl(preset.url);
                      void askCopilot({
                        customQuestion: preset.question,
                        customUrl: preset.url,
                        verdict: preset.verdict || undefined,
                        riskScore: preset.risk,
                        signals: preset.signals,
                      });
                    }}
                    className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50/70 px-3 py-1.5 text-xs font-semibold text-[#062116] transition hover:border-[#c9a24d] hover:bg-[#faf6eb]"
                  >
                    <Sparkles className="h-3 w-3 text-[#9a7322]" />
                    <span>{preset.label}</span>
                  </button>
                ))}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void askCopilot();
                }}
                className="mt-4 space-y-3"
              >
                <div>
                  <label className="mb-1 block text-xs font-bold text-slate-600">
                    Ask a Security Question
                  </label>
                  <textarea
                    rows={3}
                    value={question}
                    onChange={(e) => setQuestion(e.target.value)}
                    placeholder="Ask why a link looks suspicious, what an employee should do, or draft a warning…"
                    className="w-full rounded-2xl border border-slate-200 bg-slate-50/60 p-3.5 text-sm text-slate-900 focus:border-emerald-700 focus:bg-white focus:outline-none"
                  />
                </div>

                <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                  <div className="flex-1">
                    <label className="mb-1 flex items-center gap-1.5 text-xs font-bold text-slate-600">
                      <Link2 className="h-3.5 w-3.5 text-emerald-700" />
                      <span>Optional Suspicious Website Link</span>
                    </label>
                    <input
                      type="text"
                      value={targetUrl}
                      onChange={(e) => setTargetUrl(e.target.value)}
                      placeholder="https://example-login-check.xyz"
                      className="w-full rounded-xl border border-slate-200 bg-slate-50/60 px-3.5 py-2.5 font-mono text-xs text-slate-900 focus:border-emerald-700 focus:bg-white focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={asking}
                    className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-[#062116] px-5 py-2.5 text-sm font-bold text-white shadow-sm transition hover:bg-[#0d3b26] disabled:opacity-60"
                  >
                    {asking ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" />
                        <span>Investigating…</span>
                      </>
                    ) : (
                      <>
                        <Send className="h-4 w-4 text-[#e5c97b]" />
                        <span>Ask AI Copilot</span>
                      </>
                    )}
                  </button>
                </div>
              </form>

              {errorMsg && (
                <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs font-medium text-rose-800">
                  {errorMsg}
                </div>
              )}
            </section>

            {response && (
              <section className="editorial-card space-y-5 p-6">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4">
                  <div className="flex items-start gap-3">
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-2xl bg-[#062116] text-[#e5c97b]">
                      <Bot className="h-5 w-5" />
                    </span>
                    <div>
                      <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-700">
                        Verified Security Guidance
                      </div>
                      <h2 className="text-lg font-extrabold text-[#062116]">{response.headline}</h2>
                    </div>
                  </div>
                  <span className="rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-[11px] font-bold text-emerald-800">
                    Advisory Only · Policy Unchanged
                  </span>
                </div>

                <p className="text-sm leading-relaxed text-slate-700">{response.plain_answer}</p>

                <div>
                  <div className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                    Recommended Action Steps
                  </div>
                  <ul className="space-y-2">
                    {response.recommended_checklist.map((step) => (
                      <li
                        key={step}
                        className="flex items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-xs text-slate-800"
                      >
                        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                        <span>{step}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <div className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
                    Matched Threat Intelligence Patterns
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    {response.citations.map((cit) => (
                      <div
                        key={cit.technique_id}
                        className="rounded-2xl border border-slate-200 bg-white p-3.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="rounded-md bg-[#062116] px-2 py-0.5 text-[10px] font-bold text-[#e5c97b]">
                            Attack Pattern · {cit.technique_id.replace("MITRE ", "")}
                          </span>
                          <span className="text-[10px] font-semibold text-slate-500">
                            {cit.relevance >= 0.2 ? "Strong Match" : "Supporting Guide"}
                          </span>
                        </div>
                        <div className="mt-1.5 text-xs font-extrabold text-[#062116]">
                          {cit.title}
                        </div>
                        <p className="mt-1 text-[11px] leading-relaxed text-slate-600">
                          {cit.summary}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            )}
          </div>

          {/* Right: Playbook Directory */}
          <aside className="editorial-card h-fit p-5 lg:col-span-4">
            <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
              <BookOpen className="h-4 w-4 text-emerald-700" />
              <div>
                <h3 className="text-sm font-extrabold text-[#062116]">Security Playbooks</h3>
                <p className="text-[11px] text-slate-500">
                  Click any guide to ask Copilot immediately
                </p>
              </div>
            </div>
            <div className="mt-3 space-y-2.5">
              {playbooks.map((pb) => (
                <button
                  key={pb.doc_id}
                  type="button"
                  onClick={() => {
                    const q = `Explain ${pb.title} and what actions our team should follow.`;
                    setQuestion(q);
                    void askCopilot({ customQuestion: q });
                  }}
                  className="w-full rounded-2xl border border-slate-200/80 bg-white p-3 text-left transition hover:border-emerald-400 hover:bg-emerald-50/40"
                >
                  <div className="font-mono text-[10px] font-bold text-emerald-700">
                    {pb.technique_id}
                  </div>
                  <div className="mt-0.5 text-xs font-extrabold text-[#062116]">{pb.title}</div>
                  <p className="mt-1 line-clamp-2 text-[11px] text-slate-500">{pb.summary}</p>
                </button>
              ))}
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
