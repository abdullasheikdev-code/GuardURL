"use client";

import { useCallback, useEffect, useState } from "react";
import { Activity, CheckCircle2, Cpu, GitCompare, Loader2, RefreshCw, ShieldAlert } from "lucide-react";

interface DriftFeatureRow {
  feature: string;
  psi: number;
  ks_statistic: number;
  ks_pvalue: number;
  ref_mean: number;
  cur_mean: number;
  status: "STABLE" | "MONITOR" | "DRIFT_ALERT";
}

interface DriftReport {
  generated_at: string;
  reference_label: string;
  comparison_label: string;
  overall_status: string;
  summary: {
    total_features_monitored: number;
    stable_features: number;
    monitor_features: number;
    drift_alert_features: number;
    prediction_score_psi: number;
    prediction_score_ks: number;
    prediction_score_wasserstein: number;
  };
  top_shifted_features: DriftFeatureRow[];
  mlflow_run_id: string | null;
}

interface ModelEvalCard {
  name: string;
  pr_auc: number;
  roc_auc: number;
  brier_score: number;
  recall_at_0_1pct_fpr: number;
  recall_at_1_0pct_fpr: number;
}

interface ChallengerReport {
  generated_at: string;
  duration_seconds: number;
  eval_rows: number;
  champion_model: ModelEvalCard;
  challenger_model: ModelEvalCard;
  promotion_gate: {
    passed: boolean;
    decision: string;
    pr_auc_delta: number;
    brier_delta: number;
    reason: string;
  };
  mlflow_run_id: string | null;
}

interface MlopsStatusPayload {
  capabilities: {
    onnx_fast_path: boolean;
    char_mlp_neural: boolean;
    pytorch_char_cnn_ready: boolean;
    clip_vision_ready: boolean;
    scipy_drift_engine: boolean;
  };
  drift_report: DriftReport | null;
  challenger_report: ChallengerReport | null;
}

export function MlopsLifecyclePanel({
  formatLabel,
  accessToken,
}: {
  formatLabel: (raw: string) => string;
  accessToken?: string | null;
}) {
  const [status, setStatus] = useState<MlopsStatusPayload | null>(null);
  const [runningDrift, setRunningDrift] = useState<boolean>(false);
  const [runningChallenger, setRunningChallenger] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch("/api/v1/mlops/status");
      if (!res.ok) return;
      setStatus((await res.json()) as MlopsStatusPayload);
    } catch {
      // keep silent if endpoint unavailable
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const triggerDrift = async () => {
    setRunningDrift(true);
    setErrorMsg(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (accessToken) {
        headers.Authorization = `Bearer ${accessToken}`;
      }
      const res = await fetch("/api/v1/mlops/drift-check", {
        method: "POST",
        headers,
        body: "{}",
      });
      if (!res.ok) {
        setErrorMsg(
          res.status === 401 || res.status === 403
            ? "Analyst or Admin sign-in is required to trigger traffic shift checks."
            : "Unable to run a traffic shift check right now.",
        );
        return;
      }
      const report = (await res.json()) as DriftReport;
      setStatus((prev) => (prev ? { ...prev, drift_report: report } : prev));
    } catch {
      setErrorMsg("Unable to run a traffic shift check right now.");
    } finally {
      setRunningDrift(false);
    }
  };

  const triggerChallenger = async () => {
    setRunningChallenger(true);
    setErrorMsg(null);
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (accessToken) {
        headers.Authorization = `Bearer ${accessToken}`;
      }
      const res = await fetch("/api/v1/mlops/retrain-check", {
        method: "POST",
        headers,
        body: "{}",
      });
      if (!res.ok) {
        setErrorMsg(
          res.status === 401 || res.status === 403
            ? "Analyst or Admin sign-in is required to evaluate challenger models."
            : "Unable to evaluate the next-generation neural model right now.",
        );
        return;
      }
      const report = (await res.json()) as ChallengerReport;
      setStatus((prev) => (prev ? { ...prev, challenger_report: report } : prev));
    } catch {
      setErrorMsg("Unable to evaluate the next-generation neural model right now.");
    } finally {
      setRunningChallenger(false);
    }
  };

  if (!status) return null;
  const drift = status.drift_report;
  const chal = status.challenger_report;
  const caps = status.capabilities;

  return (
    <div className="space-y-6">
      {/* Multi-Engine Capability Readiness */}
      <section className="editorial-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
              <Cpu className="h-4 w-4 text-emerald-700" />
              <span>Active Protection Engines</span>
            </h2>
            <p className="text-xs text-slate-500">
              Live status of every detection layer running inside your workspace right now.
            </p>
          </div>
          {errorMsg && <span className="text-xs font-semibold text-rose-700">{errorMsg}</span>}
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {[
            {
              title: "Instant Link Screening",
              ready: caps.onnx_fast_path,
              detail: "Checks any link in under a millisecond before pages open",
            },
            {
              title: "Deep Character Pattern AI",
              ready: caps.char_mlp_neural,
              detail: "Neural sequence analyzer detecting subtle lookalike spelling tricks",
            },
            {
              title: "Traffic Shift Watchdog",
              ready: caps.scipy_drift_engine,
              detail: "Monitors whether incoming web threats are changing over time",
            },
            {
              title: "Visual Screenshot Inspection",
              ready: caps.pytorch_char_cnn_ready && caps.clip_vision_ready,
              detail: caps.clip_vision_ready
                ? "Visual brand impersonation matching active"
                : "Optional image-analysis server not connected on this device",
            },
          ].map((item) => (
            <div
              key={item.title}
              className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-[#062116]">{item.title}</span>
                <span
                  className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                    item.ready
                      ? "bg-emerald-100 text-emerald-800"
                      : "bg-slate-200 text-slate-700"
                  }`}
                >
                  {item.ready ? "Active" : "Standby"}
                </span>
              </div>
              <p className="mt-1.5 text-[11px] text-slate-600">{item.detail}</p>
            </div>
          ))}
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Current Production vs Next-Gen Neural Upgrade */}
        <section className="editorial-card p-6 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                <GitCompare className="h-4 w-4 text-emerald-700" />
                <span>Next-Generation Model Upgrade Check</span>
              </h2>
              <p className="text-xs text-slate-500">
                Verifies that newer neural AI upgrades outperform current protection before rollout.
              </p>
            </div>
            <button
              type="button"
              disabled={runningChallenger}
              onClick={() => void triggerChallenger()}
              className="inline-flex items-center gap-1.5 rounded-xl bg-[#062116] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#0d3b26] disabled:opacity-60"
            >
              {runningChallenger ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Testing…
                </>
              ) : (
                <>
                  <RefreshCw className="h-3.5 w-3.5 text-[#e5c97b]" /> Run Quality Check
                </>
              )}
            </button>
          </div>

          {chal && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-slate-50 p-4">
                  <div className="text-[11px] font-bold uppercase text-slate-500">
                    Current Live Protection
                  </div>
                  <div className="mt-1 font-extrabold text-[#062116]">Fast Instant Engine</div>
                  <div className="mt-2 space-y-1 font-mono text-slate-700">
                    <div>Overall Accuracy: {(chal.champion_model.pr_auc * 100).toFixed(2)}%</div>
                    <div>
                      Strict Phishing Catch:{" "}
                      {(chal.champion_model.recall_at_0_1pct_fpr * 100).toFixed(2)}%
                    </div>
                    <div>Confidence Error: {chal.champion_model.brier_score.toFixed(4)}</div>
                  </div>
                </div>

                <div className="rounded-2xl border border-[#c9a24d]/45 bg-[#faf6eb] p-4">
                  <div className="text-[11px] font-bold uppercase text-[#8f6716]">
                    Next-Gen Neural Candidate
                  </div>
                  <div className="mt-1 font-extrabold text-[#062116]">Deep Character + Tree AI</div>
                  <div className="mt-2 space-y-1 font-mono text-slate-800">
                    <div>Overall Accuracy: {(chal.challenger_model.pr_auc * 100).toFixed(2)}%</div>
                    <div>
                      Strict Phishing Catch:{" "}
                      {(chal.challenger_model.recall_at_0_1pct_fpr * 100).toFixed(2)}%
                    </div>
                    <div>Confidence Error: {chal.challenger_model.brier_score.toFixed(4)}</div>
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-2 rounded-2xl border border-emerald-200 bg-emerald-50/75 p-3.5 text-emerald-950">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
                <div>
                  <strong>
                    {chal.promotion_gate.passed
                      ? "Approved for Controlled Rollout:"
                      : "Keep Current Live Engine:"}
                  </strong>{" "}
                  Tested across {chal.eval_rows.toLocaleString()} unseen websites in{" "}
                  {chal.duration_seconds}s — caught{" "}
                  {(
                    (chal.challenger_model.recall_at_0_1pct_fpr -
                      chal.champion_model.recall_at_0_1pct_fpr) *
                    100
                  ).toFixed(1)}
                  % more threats under ultra-strict false-alarm limits.
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Live Data & Score Shift Monitor */}
        <section className="editorial-card p-6 lg:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                <Activity className="h-4 w-4 text-emerald-700" />
                <span>Incoming Traffic Stability Monitor</span>
              </h2>
              <p className="text-xs text-slate-500">
                Checks whether new websites match historical patterns or show emerging attack styles.
              </p>
            </div>
            <button
              type="button"
              disabled={runningDrift}
              onClick={() => void triggerDrift()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2 text-xs font-bold text-[#062116] hover:bg-emerald-100 disabled:opacity-60"
            >
              {runningDrift ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Checking…
                </>
              ) : (
                <>
                  <RefreshCw className="h-3.5 w-3.5 text-emerald-700" /> Check Traffic Stability
                </>
              )}
            </button>
          </div>

          {drift && (
            <div className="mt-4 space-y-3 text-xs">
              <div className="grid grid-cols-3 gap-2.5 text-center">
                <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-2.5">
                  <div className="text-lg font-extrabold text-emerald-800">
                    {String(drift.summary.stable_features)}
                  </div>
                  <div className="text-[10px] font-semibold text-emerald-700">Steady Signals</div>
                </div>
                <div className="rounded-xl border border-amber-200 bg-amber-50 p-2.5">
                  <div className="text-lg font-extrabold text-amber-800">
                    {String(drift.summary.monitor_features)}
                  </div>
                  <div className="text-[10px] font-semibold text-amber-700">Minor Changes</div>
                </div>
                <div className="rounded-xl border border-rose-200 bg-rose-50 p-2.5">
                  <div className="text-lg font-extrabold text-rose-800">
                    {String(drift.summary.drift_alert_features)}
                  </div>
                  <div className="text-[10px] font-semibold text-rose-700">Pattern Shifts</div>
                </div>
              </div>

              <div className="space-y-1.5">
                {drift.top_shifted_features.slice(0, 4).map((row) => (
                  <div
                    key={row.feature}
                    className="flex items-center justify-between rounded-xl border border-slate-200/80 bg-white px-3 py-2"
                  >
                    <span className="font-semibold text-[#062116]">{formatLabel(row.feature)}</span>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-slate-500">
                        Shift {row.psi.toFixed(2)}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          row.status === "DRIFT_ALERT"
                            ? "bg-rose-100 text-rose-700"
                            : row.status === "MONITOR"
                              ? "bg-amber-100 text-amber-800"
                              : "bg-emerald-100 text-emerald-700"
                        }`}
                      >
                        {row.status === "DRIFT_ALERT"
                          ? "Pattern Shift"
                          : row.status === "MONITOR"
                            ? "Watch"
                            : "Steady"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="flex items-center justify-between text-[11px] text-slate-500">
                <span>Overall Shift Index: {drift.summary.prediction_score_psi.toFixed(3)}</span>
                {drift.overall_status !== "HEALTHY" && (
                  <span className="inline-flex items-center gap-1 font-semibold text-amber-700">
                    <ShieldAlert className="h-3.5 w-3.5" /> Monitoring Active
                  </span>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
