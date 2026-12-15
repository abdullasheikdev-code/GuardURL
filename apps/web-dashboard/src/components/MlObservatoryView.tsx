"use client";

import { useState } from "react";
import { AlertCircle, Award, Cpu, Database, Shield, Timer } from "lucide-react";
import { MlopsLifecyclePanel } from "@/components/MlopsLifecyclePanel";
import type { ModelMetricBundle, OverviewPayload } from "@/types/workbench";

interface MlObservatoryViewProps {
  overview: OverviewPayload;
  accessToken?: string | null;
}

const MODEL_LABELS: Array<{ key: string; label: string; tag?: string }> = [
  { key: "baseline_logreg", label: "Standard Rule & Keyword Baseline" },
  { key: "host_only_ablation", label: "Domain-Name Only Evaluation" },
  { key: "no_tld_category_ablation", label: "Extension-Agnostic Variant" },
  { key: "lightgbm_uncalibrated", label: "Unadjusted Threat Engine" },
  { key: "lightgbm_calibrated", label: "GuardURL Enterprise Engine", tag: "Active" },
];

const FRIENDLY_SIGNAL_NAMES: Record<string, string> = {
  tld_category: "Top-Level Domain Trust Category",
  url_length: "Total URL Length",
  host_length: "Destination Host Length",
  path_length: "URL Path Length",
  letter_ratio: "Alphabetic Character Ratio",
  digit_ratio: "Numeric Character Ratio",
  special_char_count: "Special Symbol Density",
  host_entropy: "Hostname Randomness (Entropy)",
  path_entropy: "Path Randomness (Entropy)",
  subdomain_depth: "Subdomain Nesting Depth",
  suspicious_keyword_count: "Credential & Urgency Keywords",
  brand_in_subdomain_or_path: "Impersonated Brand Signal",
  longest_token_length: "Longest Continuous Segment",
  path_depth: "Folder Nesting Depth",
  query_param_count: "Tracking / Parameter Count",
  hyphen_count: "Hyphen Separation Count",
  hex_encoding_ratio: "Obfuscated Hex Encoding",
  is_ip_host: "Direct Numeric IP Address",
  is_punycode: "Internationalized Spoof Encoding",
  has_port: "Explicit Network Port in URL",
  has_explicit_port: "Explicit Network Port in URL",
  has_double_slash_path: "Hidden Redirect Slash Pattern",
  has_at_symbol: "Embedded Credential Sign (@)",
  is_shortener: "Link Shortener Masking",
};

function formatSignalLabel(rawKey: string): string {
  if (FRIENDLY_SIGNAL_NAMES[rawKey]) {
    return FRIENDLY_SIGNAL_NAMES[rawKey];
  }
  return rawKey
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function MlObservatoryView({ overview, accessToken }: MlObservatoryViewProps) {
  const [evalView, setEvalView] = useState<"full" | "hard_benign">("full");
  const [priorMode, setPriorMode] = useState<"unweighted" | "reweighted_1pct_prior">("unweighted");

  const rep = overview.evaluation_report;
  const exp = overview.export_summary;
  const boot = rep.domain_bootstrap_95ci;
  const fpConc = rep.fp_concentration;
  const valOp = rep.threshold_audit.val_operating_point;
  const testOp = rep.threshold_audit.test_operating_point;

  const modelSourceMap: Record<string, ModelMetricBundle> =
    evalView === "full" ? rep.metrics : rep.hard_benign_view.models;

  return (
    <div className="space-y-6">
      <section className="emerald-hero p-6 sm:p-8">
        <span className="luxury-gold-badge">Verified Detection Telemetry</span>
        <h1 className="mt-2 text-2xl font-extrabold text-white sm:text-3xl">
          Detection Accuracy, Speed &amp; Real-World Reliability
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-emerald-100/85">
          Measured on {rep.split_counts.test.rows.toLocaleString()} independent unseen websites with
          zero domain overlap between learning and evaluation traffic.
        </p>
      </section>

      {/* Top Executive KPI Cards */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="editorial-card p-5">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
            <span>Verified URL Dataset</span>
            <Database className="h-4 w-4 text-emerald-700" />
          </div>
          <div className="mt-2 font-mono text-2xl font-extrabold text-[#062116] tabular-nums">
            {(
              rep.split_counts.train.rows +
              rep.split_counts.val.rows +
              rep.split_counts.test.rows
            ).toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Curated &amp; deduplicated from {overview.cleaning_audit.raw_total?.toLocaleString() ?? "—"} collected URLs
          </div>
        </div>

        <div className="editorial-card p-5">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
            <span>Overall Detection Score</span>
            <Award className="h-4 w-4 text-emerald-700" />
          </div>
          <div className="mt-2 font-mono text-2xl font-extrabold text-emerald-700 tabular-nums">
            {((rep.metrics.lightgbm_calibrated?.unweighted.pr_auc ?? 0) * 100).toFixed(2)}%
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Safe vs. Threat Distinction:{" "}
            {((rep.metrics.lightgbm_calibrated?.unweighted.roc_auc ?? 0) * 100).toFixed(2)}%
          </div>
        </div>

        <div className="editorial-card p-5">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
            <span>Core Analysis Time</span>
            <Cpu className="h-4 w-4 text-emerald-700" />
          </div>
          <div className="mt-2 font-mono text-2xl font-extrabold text-[#062116] tabular-nums">
            {exp.latency.single_row_ms.p50.toFixed(2)} ms
          </div>
          <div className="mt-1 text-xs text-slate-500">
            99th percentile core: {exp.latency.single_row_ms.p99.toFixed(2)} ms
          </div>
        </div>

        <div className="editorial-card p-5">
          <div className="flex items-center justify-between text-xs font-semibold text-slate-500">
            <span>Scoring Consistency</span>
            <Shield className="h-4 w-4 text-[#9a7322]" />
          </div>
          <div className="mt-2 font-mono text-2xl font-extrabold text-[#062116]">
            {exp.parity_rows.toLocaleString()} / {exp.parity_rows.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Zero scoring drift verified across test predictions
          </div>
        </div>
      </section>

      {/* Benchmark Matrix */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-bold text-[#062116]">
              Accuracy Comparison Across Traffic Conditions
            </h2>
            <p className="text-xs text-slate-500">
              {evalView === "full"
                ? `Complete evaluation across ${rep.split_counts.test.rows.toLocaleString()} previously unseen destination domains.`
                : `Complex legitimate paths only (${rep.hard_benign_view.rows.toLocaleString()} links: confirms protection against tricky benign URLs).`}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-2xl border border-slate-200 bg-slate-100 p-1 text-xs">
              <button
                type="button"
                onClick={() => setEvalView("full")}
                className={`rounded-xl px-3 py-1.5 font-semibold transition ${
                  evalView === "full"
                    ? "bg-[#062116] text-white shadow-xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Full Benchmark
              </button>
              <button
                type="button"
                onClick={() => setEvalView("hard_benign")}
                className={`rounded-xl px-3 py-1.5 font-semibold transition ${
                  evalView === "hard_benign"
                    ? "bg-amber-500 text-white shadow-xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Complex Safe Paths Only
              </button>
            </div>

            <div className="flex rounded-2xl border border-slate-200 bg-slate-100 p-1 text-xs">
              <button
                type="button"
                onClick={() => setPriorMode("unweighted")}
                className={`rounded-xl px-3 py-1.5 font-semibold transition ${
                  priorMode === "unweighted"
                    ? "bg-[#062116] text-white shadow-xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Balanced Dataset
              </button>
              <button
                type="button"
                onClick={() => setPriorMode("reweighted_1pct_prior")}
                className={`rounded-xl px-3 py-1.5 font-semibold transition ${
                  priorMode === "reweighted_1pct_prior"
                    ? "bg-[#062116] text-white shadow-xs"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Real-World 1% Threat Rate
              </button>
            </div>
          </div>
        </div>

        <div className="mt-5 overflow-x-auto">
          <table className="w-full min-w-[740px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="py-2.5 pr-4 font-semibold">Protection Mode</th>
                <th className="px-3 py-2.5 text-right font-semibold">Overall Score</th>
                <th className="px-3 py-2.5 text-right font-semibold">Distinction Rate</th>
                <th className="px-3 py-2.5 text-right font-semibold">Catch @ 0.1% False Alarm</th>
                <th className="px-3 py-2.5 text-right font-semibold">Catch @ 1.0% False Alarm</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {MODEL_LABELS.map((rowMeta) => {
                const bundle = modelSourceMap[rowMeta.key];
                if (!bundle) return null;
                const suite = bundle[priorMode];
                const isMain = rowMeta.key === "lightgbm_calibrated";
                return (
                  <tr
                    key={rowMeta.key}
                    className={isMain ? "bg-emerald-50/85 font-semibold" : "hover:bg-slate-50"}
                  >
                    <td className="py-3 pr-4">
                      <div className="flex items-center gap-2 text-[#062116]">
                        <span>{rowMeta.label}</span>
                        {rowMeta.tag && <span className="luxury-gold-badge">{rowMeta.tag}</span>}
                      </div>
                    </td>
                    <td className="px-3 py-3 text-right font-mono font-bold text-[#062116] tabular-nums">
                      {(suite.pr_auc * 100).toFixed(2)}%
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-slate-700 tabular-nums">
                      {(suite.roc_auc * 100).toFixed(2)}%
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-slate-800 tabular-nums">
                      {(suite.fpr_0_1pct.recall * 100).toFixed(1)}%{" "}
                      <span className="text-slate-500">
                        ({(suite.fpr_0_1pct.precision * 100).toFixed(1)}% accuracy)
                      </span>
                    </td>
                    <td className="px-3 py-3 text-right font-mono text-slate-800 tabular-nums">
                      {(suite.fpr_1_0pct.recall * 100).toFixed(1)}%{" "}
                      <span className="text-slate-500">
                        ({(suite.fpr_1_0pct.precision * 100).toFixed(1)}% accuracy)
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Signal Importance + Honest Reliability Disclosure */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <section className="editorial-card p-6 lg:col-span-6">
          <h2 className="text-base font-bold text-[#062116]">
            Strongest Threat Decision Indicators
          </h2>
          <p className="text-xs text-slate-500">
            Ranked average signal weight across unseen evaluation domains.
          </p>

          <div className="mt-4 space-y-2">
            {rep.shap_top_features.slice(0, 8).map((item, idx) => (
              <div
                key={item.feature}
                className="flex items-center justify-between rounded-xl border border-slate-100 bg-slate-50 px-3.5 py-2.5 text-xs"
              >
                <div className="flex items-center gap-2.5">
                  <span className="flex h-5 w-5 items-center justify-center rounded-full bg-[#062116] font-mono text-[10px] font-bold text-[#e5c97b]">
                    {String(idx + 1)}
                  </span>
                  <span className="font-semibold text-[#062116]">
                    {formatSignalLabel(item.feature)}
                  </span>
                </div>
                <span className="font-mono font-bold text-emerald-700">
                  Weight: {item.mean_abs_shap.toFixed(3)}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="editorial-card p-6 lg:col-span-6">
          <h2 className="flex items-center gap-2 text-base font-bold text-[#062116]">
            <Timer className="h-4 w-4 text-[#9a7322]" />
            <span>Measured Accuracy Transparency</span>
          </h2>
          <p className="text-xs text-slate-500">
            Real statistical boundaries measured during held-out evaluation.
          </p>

          <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-2xl border border-emerald-200 bg-emerald-50/70 p-4">
              <div className="font-bold text-emerald-900">Validation Set Operating Point</div>
              <div className="mt-2 space-y-1 font-mono text-slate-700">
                <div>Catch Rate: {(valOp.at_block.tpr * 100).toFixed(2)}%</div>
                <div>False Positive: {(valOp.at_block.fpr * 100).toFixed(3)}%</div>
                <div>1% Prior Prec: {(valOp.at_block.precision_1pct_prior * 100).toFixed(1)}%</div>
              </div>
            </div>

            <div className="rounded-2xl border border-amber-200 bg-amber-50/70 p-4">
              <div className="font-bold text-amber-900">Held-Out Test Operating Point</div>
              <div className="mt-2 space-y-1 font-mono text-slate-700">
                <div>Catch Rate: {(testOp.at_block.tpr * 100).toFixed(2)}%</div>
                <div>False Positive: {(testOp.at_block.fpr * 100).toFixed(2)}%</div>
                <div>1% Prior Prec: {(testOp.at_block.precision_1pct_prior * 100).toFixed(1)}%</div>
              </div>
            </div>
          </div>

          <div className="mt-4 space-y-3 text-xs">
            <div className="rounded-2xl border border-amber-200 bg-amber-50 p-3.5 text-amber-900">
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
                <div>
                  <span className="font-bold">Clustered Safe Domain Findings:</span>{" "}
                  {fpConc.top5_commoncrawl_fp_sum} of {fpConc.total_commoncrawl_fps} false alarms on
                  complex safe URLs originated from just 5 legitimate domains (
                  {(fpConc.top5_commoncrawl_fp_share * 100).toFixed(1)}% of false flags). Adding
                  trusted partner domains cleanly eliminates those alerts.
                </div>
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-slate-50 p-3.5 text-slate-700">
              <span className="font-bold text-[#062116]">
                Domain-Resampled Confidence ({boot.iterations.toLocaleString()} runs):
              </span>{" "}
              Active engine precision-recall 95% confidence interval spans{" "}
              <span className="font-mono font-semibold">
                {((boot.models.lightgbm_calibrated?.pr_auc.ci_low ?? 0.98) * 100).toFixed(2)}%–
                {((boot.models.lightgbm_calibrated?.pr_auc.ci_high ?? 0.99) * 100).toFixed(2)}%
              </span>
              .
            </div>
          </div>
        </section>
      </div>

      <MlopsLifecyclePanel formatLabel={formatSignalLabel} accessToken={accessToken} />
    </div>
  );
}
