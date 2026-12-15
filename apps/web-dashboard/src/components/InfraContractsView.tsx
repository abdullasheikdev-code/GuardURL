"use client";

import { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, FileCheck2, RefreshCw, Server, XCircle } from "lucide-react";
import type {
  ContractTopicItem,
  ContractValidationResult,
  InfraStatusPayload,
} from "@/types/workbench";

interface InfraContractsViewProps {
  infra: InfraStatusPayload;
  contracts: ContractTopicItem[];
  onRefreshInfra: () => Promise<void>;
  refreshing: boolean;
}

const FRIENDLY_SERVICE_LABELS: Record<string, { title: string; role: string }> = {
  postgres: {
    title: "Identity & Audit Vault",
    role: "Stores organizations, team accounts, domain policies, and verified security decisions.",
  },
  redis: {
    title: "Fast Reputation Memory",
    role: "Accelerates known threat checks and per-workspace request quotas.",
  },
  kafka: {
    title: "Threat Event Stream",
    role: "Routes suspicious links and analyst reviews cleanly across background analyzers.",
  },
  minio: {
    title: "Isolated Screenshot Storage",
    role: "Retains visual captures from quarantined website inspections.",
  },
};

export function InfraContractsView({
  infra,
  contracts,
  onRefreshInfra,
  refreshing,
}: InfraContractsViewProps) {
  const [selectedTopic, setSelectedTopic] = useState<string>(
    contracts[0]?.topic ?? "url.scan.requested",
  );
  const currentContract =
    contracts.find((c) => c.topic === selectedTopic) ?? contracts[0] ?? null;
  const [payloadText, setPayloadText] = useState<string>(() =>
    currentContract ? JSON.stringify(currentContract.sample_payload, null, 2) : "{}",
  );
  const [validationResult, setValidationResult] = useState<ContractValidationResult | null>(null);
  const [validating, setValidating] = useState<boolean>(false);
  const [showVerifier, setShowVerifier] = useState<boolean>(false);

  const handleTopicSelect = (topic: string) => {
    setSelectedTopic(topic);
    const next = contracts.find((c) => c.topic === topic);
    if (next) {
      setPayloadText(JSON.stringify(next.sample_payload, null, 2));
    }
    setValidationResult(null);
  };

  const handleValidate = async () => {
    if (!currentContract) return;
    setValidating(true);
    try {
      const parsed = JSON.parse(payloadText) as Record<string, unknown>;
      const resp = await fetch("/api/v1/contracts/validate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ topic: currentContract.topic, payload: parsed }),
      });
      const res = (await resp.json()) as ContractValidationResult;
      setValidationResult(res);
    } catch (err) {
      setValidationResult({
        topic: currentContract.topic,
        valid: false,
        errors: [err instanceof Error ? err.message : "Invalid payload format"],
        model_name: currentContract.title,
      });
    } finally {
      setValidating(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="emerald-hero p-6 sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="luxury-gold-badge">Live Operations</span>
            <h1 className="mt-2 text-2xl font-extrabold text-white sm:text-3xl">
              System Health &amp; Data Integrity
            </h1>
            <p className="mt-1 text-sm text-emerald-100/80">
              Real-time connectivity across core storage, caching, and threat alert pipelines.
            </p>
          </div>

          <button
            type="button"
            disabled={refreshing}
            onClick={() => {
              void onRefreshInfra();
            }}
            className="inline-flex items-center gap-2 rounded-xl border border-white/20 bg-white/10 px-4 py-2 text-xs font-bold text-white transition hover:bg-white/20 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            <span>{refreshing ? "Checking Services..." : "Refresh Health"}</span>
          </button>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {infra.services.map((svc) => {
          const isUp = svc.status === "UP";
          const friendly = FRIENDLY_SERVICE_LABELS[svc.id] ?? {
            title: svc.name,
            role: svc.detail,
          };
          return (
            <div
              key={svc.id}
              className={`editorial-card p-5 transition ${
                isUp ? "border-emerald-300 bg-emerald-50/45" : "border-slate-200 bg-white"
              }`}
            >
              <div className="flex items-center justify-between">
                <Server className={`h-4 w-4 ${isUp ? "text-emerald-700" : "text-slate-400"}`} />
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                    isUp
                      ? "bg-emerald-600 text-white"
                      : "bg-teal-50 text-teal-800 ring-1 ring-teal-200"
                  }`}
                >
                  {isUp ? "OPERATIONAL" : "ACTIVE · LOCAL MODE"}
                </span>
              </div>
              <h2 className="mt-3 text-sm font-bold text-[#062116]">{friendly.title}</h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">{friendly.role}</p>
              {svc.latency_ms !== null && (
                <div className="mt-3 font-mono text-[11px] font-semibold text-emerald-700">
                  Response: {svc.latency_ms.toFixed(1)} ms
                </div>
              )}
            </div>
          );
        })}
      </section>

      {/* Collapsible Advanced Event Integrity Verifier */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-bold text-[#062116]">
              <FileCheck2 className="h-4 w-4 text-emerald-700" />
              <span>Data Integrity Check (Optional)</span>
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              For administrators who want to test that alert formats match security rules.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowVerifier((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-emerald-50"
          >
            {showVerifier ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            <span>{showVerifier ? "Hide Verifier" : "Open Advanced Verifier"}</span>
          </button>
        </div>

        {showVerifier && (
          <div className="mt-5 space-y-4 border-t border-slate-100 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-2">
                {contracts.map((c) => (
                  <button
                    key={c.topic}
                    type="button"
                    onClick={() => {
                      handleTopicSelect(c.topic);
                    }}
                    className={`rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
                      selectedTopic === c.topic
                        ? "border-[#062116] bg-[#062116] text-white"
                        : "border-slate-200 bg-slate-50 text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    {c.title}
                  </button>
                ))}
              </div>
              <button
                type="button"
                disabled={validating || !currentContract}
                onClick={() => {
                  void handleValidate();
                }}
                className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-bold text-[#e5c97b] shadow-sm transition hover:brightness-110 disabled:opacity-50"
              >
                {validating ? "Checking..." : "Verify Format"}
              </button>
            </div>

            {validationResult && (
              <div
                className={`flex items-start gap-2.5 rounded-2xl border p-3.5 text-xs ${
                  validationResult.valid
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-rose-200 bg-rose-50 text-rose-900"
                }`}
              >
                {validationResult.valid ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                )}
                <div>
                  <div className="font-bold">
                    {validationResult.valid
                      ? `Verified valid ${validationResult.model_name}`
                      : `Format validation error in ${validationResult.model_name}`}
                  </div>
                  {validationResult.errors.length > 0 && (
                    <ul className="mt-1 list-disc pl-4 font-mono text-[11px]">
                      {validationResult.errors.map((err) => (
                        <li key={err}>{err}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}

            {currentContract && (
              <div>
                <textarea
                  value={payloadText}
                  onChange={(e) => {
                    setPayloadText(e.target.value);
                  }}
                  rows={12}
                  spellCheck={false}
                  className="w-full rounded-2xl border border-emerald-950/15 bg-[#062116] p-4 font-mono text-xs leading-relaxed text-emerald-100 outline-none focus:border-[#c9a24d]"
                />
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
