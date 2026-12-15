"use client";

import { useState } from "react";
import { ArrowRight, BookOpen, CheckCircle2, Circle, FileText, GitBranch } from "lucide-react";
import type { OverviewPayload } from "@/types/workbench";

interface ArchitectureAdrViewProps {
  overview: OverviewPayload;
}

const PIPELINE_STAGES = [
  {
    phase: "Phase 4 (Next)",
    name: "Control Plane",
    stack: "Spring Boot 3 (Java)",
    desc: "Edge JWT/OAuth2, SHA-256 API keys, RBAC, sliding-window rate limiting",
    active: false,
  },
  {
    phase: "Phases 1–3",
    name: "Fast Path Inference",
    stack: "FastAPI + ONNX + RedisBloom",
    desc: "<25ms p99 SLA · JWT/API-key auth, global verdict cache, ADR-007 tenant lists",
    active: true,
  },
  {
    phase: "Phases 1–3",
    name: "Kafka KRaft Bus",
    stack: "JSON Schema v1 + DLQ",
    desc: "Async keyed dispatches via url.scan.requested with DLQ fallback",
    active: true,
  },
  {
    phase: "Phase 5",
    name: "Slow Path Workers",
    stack: "WHOIS · Playwright · CLIP",
    desc: "Enrichment, SHAP, MinIO DOM/screenshot, pgvector brand match",
    active: false,
  },
];

export function ArchitectureAdrView({ overview }: ArchitectureAdrViewProps) {
  const [search, setSearch] = useState<string>("");
  const [showCard, setShowCard] = useState<boolean>(false);

  const filteredAdrs = overview.decisions.filter((adr) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      adr.id.toLowerCase().includes(q) ||
      adr.title.toLowerCase().includes(q) ||
      adr.context.toLowerCase().includes(q) ||
      adr.decision.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      {/* System Pipeline Flow */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-emerald-700">
              <GitBranch className="h-3.5 w-3.5" />
              <span>Blueprint (docs/ARCHITECTURE.md v1.0)</span>
            </div>
            <h2 className="mt-1 text-lg font-bold text-slate-900">
              Split Fast-Path / Slow-Path Architecture &amp; Build Status
            </h2>
          </div>

          <button
            type="button"
            onClick={() => {
              setShowCard((prev) => !prev);
            }}
            className="inline-flex items-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-semibold text-slate-800 transition hover:border-emerald-400 hover:bg-emerald-50"
          >
            <FileText className="h-3.5 w-3.5 text-emerald-700" />
            <span>{showCard ? "Hide Full model_card.md" : "View Full model_card.md"}</span>
          </button>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-4">
          {PIPELINE_STAGES.map((st, idx) => (
            <div key={st.name} className="relative flex items-stretch gap-2">
              <div
                className={`flex-1 rounded-2xl border p-4 ${
                  st.active
                    ? "border-emerald-300 bg-emerald-50/75"
                    : "border-slate-200 bg-slate-50"
                }`}
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] font-bold uppercase text-emerald-800">
                    {st.phase}
                  </span>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                      st.active
                        ? "bg-emerald-600 text-white"
                        : "bg-slate-200 text-slate-600"
                    }`}
                  >
                    {st.active ? "Live Now" : "Planned"}
                  </span>
                </div>
                <div className="mt-2 text-sm font-bold text-slate-900">{st.name}</div>
                <div className="font-mono text-[11px] font-semibold text-emerald-700">{st.stack}</div>
                <p className="mt-1.5 text-xs text-slate-600">{st.desc}</p>
              </div>
              {idx < PIPELINE_STAGES.length - 1 && (
                <div className="hidden items-center text-slate-400 md:flex">
                  <ArrowRight className="h-4 w-4" />
                </div>
              )}
            </div>
          ))}
        </div>

        {showCard && (
          <div className="mt-5 rounded-2xl bg-[#071f15] p-4">
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap font-mono text-xs leading-relaxed text-emerald-100">
              {overview.model_card_markdown}
            </pre>
          </div>
        )}
      </section>

      {/* Checklist & ADRs */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="editorial-card p-6 lg:col-span-5">
          <h2 className="text-base font-bold text-slate-900">Build Phase Progress (Phases 0–9)</h2>
          <div className="mt-4 space-y-2.5">
            {overview.checklist.map((item) => (
              <div
                key={item.phase}
                className={`flex items-start gap-3 rounded-2xl border p-3 text-xs ${
                  item.done
                    ? "border-emerald-200 bg-emerald-50/70 text-slate-800"
                    : "border-slate-200 bg-slate-50 text-slate-500"
                }`}
              >
                {item.done ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" />
                ) : (
                  <Circle className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                )}
                <div>
                  <span className="font-mono font-bold text-slate-900">
                    Phase {String(item.phase)}:
                  </span>{" "}
                  <span>{item.title}</span>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="editorial-card p-6 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <BookOpen className="h-4 w-4 text-emerald-700" />
              <h2 className="text-base font-bold text-slate-900">
                Architecture Decision Records ({overview.decisions.length} ADRs)
              </h2>
            </div>
            <input
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
              }}
              placeholder="Filter ADRs (pgvector, MLflow, RLS)..."
              className="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 outline-none focus:border-emerald-500 sm:w-64"
            />
          </div>

          <div className="mt-4 max-h-[620px] space-y-3 overflow-y-auto pr-1">
            {filteredAdrs.map((adr) => (
              <article
                key={adr.id}
                className="rounded-2xl border border-slate-200 bg-slate-50 p-4 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-bold text-slate-900">
                    <span className="font-mono text-emerald-700">{adr.id}:</span> {adr.title}
                  </div>
                  <div className="flex items-center gap-2 font-mono text-[10px]">
                    <span className="rounded-full bg-emerald-100 px-2 py-0.5 font-bold text-emerald-800">
                      {adr.status}
                    </span>
                    <span className="text-slate-500">{adr.date}</span>
                  </div>
                </div>
                <p className="mt-2 leading-relaxed text-slate-700">
                  <strong className="text-slate-900">Decision:</strong> {adr.decision}
                </p>
                <p className="mt-1.5 leading-relaxed text-slate-600">
                  <strong className="text-slate-800">Consequences:</strong> {adr.consequences}
                </p>
              </article>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
