"use client";

import { useState } from "react";
import {
  Calculator,
  Check,
  CheckCircle2,
  Crown,
  Minus,
  Shield,
  Sparkles,
  X,
} from "lucide-react";

interface StrategicPlansPanelProps {
  currentPlan: "free" | "pro" | "enterprise";
  isAdmin: boolean;
  activeKeysCount: number;
  memberCount: number;
  rateLimitRpm: number;
  onSelectPlan: (plan: "free" | "pro" | "enterprise") => void;
}

const PLANS: Array<{
  id: "free" | "pro" | "enterprise";
  name: string;
  monthlyUsd: number;
  cadence: string;
  quota: string;
  badge?: string;
  desc: string;
  features: string[];
}> = [
  {
    id: "free",
    name: "Starter Shield",
    monthlyUsd: 0,
    cadence: "free forever",
    quota: "60 checks / minute · Up to 3 seats",
    desc: "Essential real-time link screening for individuals and small pilot teams.",
    features: [
      "Instant Link Safety Scanner (<25 ms)",
      "Chrome & Edge Browser Web Shield",
      "Up to 3 workspace team members",
      "7-day link check activity log",
    ],
  },
  {
    id: "pro",
    name: "Business Protection",
    monthlyUsd: 149,
    cadence: "/ workspace / month",
    quota: "600 checks / minute · Up to 25 seats",
    badge: "Most Popular",
    desc: "Complete phishing protection, live team alerts, bulk screening, and AI guidance.",
    features: [
      "Everything in Starter Shield",
      "Deep Website Age & Certificate Audit",
      "Live Workspace Threat Stream & Bulk CSV Audit",
      "AI Security Copilot with incident checklists",
      "Custom Trusted & Blocked Domain Rules",
    ],
  },
  {
    id: "enterprise",
    name: "Enterprise Command",
    monthlyUsd: 799,
    cadence: "/ organization / month",
    quota: "5,000 checks / minute · Unlimited seats",
    badge: "Complete Suite",
    desc: "Continuous model governance, SSO access, dedicated tenant isolation, and priority SLA.",
    features: [
      "Everything in Business Protection",
      "Continuous Threat Shift & AI Upgrade Watchdog",
      "Enterprise Single Sign-On (Google, GitHub, Okta)",
      "Multi-key automation vault & full compliance log",
      "Priority SLA & dedicated onboarding review",
    ],
  },
];

const COMPARISON_ROWS: Array<{
  feature: string;
  free: string | boolean;
  pro: string | boolean;
  enterprise: string | boolean;
}> = [
  { feature: "Checks per minute", free: "60 / min", pro: "600 / min", enterprise: "5,000 / min" },
  { feature: "Team seats", free: "Up to 3", pro: "Up to 25", enterprise: "Unlimited" },
  { feature: "Instant & Bulk Link Auditing", free: true, pro: true, enterprise: true },
  { feature: "Live Domain & Certificate Deep Check", free: false, pro: true, enterprise: true },
  { feature: "Live Workspace Threat Stream", free: false, pro: true, enterprise: true },
  { feature: "AI Security Copilot & Playbooks", free: false, pro: true, enterprise: true },
  { feature: "Enterprise SSO (Google / GitHub / Okta)", free: false, pro: false, enterprise: true },
  { feature: "Continuous AI Model & Shift Watchdog", free: false, pro: false, enterprise: true },
];

export function StrategicPlansPanel({
  currentPlan,
  isAdmin,
  activeKeysCount,
  memberCount,
  rateLimitRpm,
  onSelectPlan,
}: StrategicPlansPanelProps) {
  const [annualBilling, setAnnualBilling] = useState<boolean>(true);
  const [teamSeats, setTeamSeats] = useState<number>(75);
  const [showCompare, setShowCompare] = useState<boolean>(false);
  const [salesOpen, setSalesOpen] = useState<boolean>(false);
  const [salesEmail, setSalesEmail] = useState<string>("");
  const [salesNote, setSalesNote] = useState<string>("");
  const [salesSent, setSalesSent] = useState<boolean>(false);

  const monthlyChecksEstimate = teamSeats * 450;
  const recommendedTier =
    teamSeats <= 10
      ? "Starter Shield"
      : teamSeats <= 150
        ? "Business Protection"
        : "Enterprise Command";
  const annualRiskReduction = teamSeats * 180;

  return (
    <section className="editorial-card space-y-6 p-6">
      {/* Live Workspace Allowance Overview */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs">
          <div className="font-semibold text-slate-500">Current Rate Allowance</div>
          <div className="mt-1 text-xl font-extrabold text-[#062116]">
            {rateLimitRpm.toLocaleString()} <span className="text-xs font-semibold">checks/min</span>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
            <div
              className="h-full rounded-full bg-emerald-600"
              style={{
                width: `${String(Math.min(100, Math.max(12, Math.round((rateLimitRpm / 5000) * 100))))}%`,
              }}
            />
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs">
          <div className="font-semibold text-slate-500">Active Integration Keys</div>
          <div className="mt-1 text-xl font-extrabold text-[#062116]">
            {String(activeKeysCount)} <span className="text-xs font-semibold">issued</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Protected via encrypted key vault
          </div>
        </div>
        <div className="rounded-2xl border border-slate-200/80 bg-slate-50/70 p-4 text-xs">
          <div className="font-semibold text-slate-500">Team Seats Occupied</div>
          <div className="mt-1 text-xl font-extrabold text-[#062116]">
            {String(memberCount)}{" "}
            <span className="text-xs font-semibold">
              {currentPlan === "enterprise" ? "/ unlimited" : currentPlan === "pro" ? "/ 25 seats" : "/ 3 seats"}
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Role-scoped access controls active
          </div>
        </div>
      </div>

      {/* Header + Billing Cycle Toggle + Estimator */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-100 pb-5">
        <div className="space-y-3">
          <div>
            <span className="luxury-gold-badge">Plans &amp; Workspace Licensing</span>
            <h2 className="mt-2 text-lg font-extrabold text-[#062116]">
              Scale Link Protection as Your Organization Grows
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Switch tiers anytime — your workspace rate limits and API quotas update immediately.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1 text-xs font-bold">
              <button
                type="button"
                onClick={() => setAnnualBilling(false)}
                className={`rounded-lg px-3 py-1.5 transition ${
                  !annualBilling ? "bg-[#062116] text-white shadow-xs" : "text-slate-600"
                }`}
              >
                Monthly
              </button>
              <button
                type="button"
                onClick={() => setAnnualBilling(true)}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 transition ${
                  annualBilling ? "bg-[#062116] text-white shadow-xs" : "text-slate-600"
                }`}
              >
                <span>Annual</span>
                <span className="rounded-full bg-[#e5c97b] px-2 py-0.5 text-[10px] font-extrabold text-[#062116]">
                  Save 20%
                </span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => setShowCompare((v) => !v)}
              className="rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-bold text-[#062116] hover:bg-slate-50"
            >
              {showCompare ? "Hide Feature Comparison" : "Compare Plan Features"}
            </button>

            <button
              type="button"
              onClick={() => {
                setSalesOpen(true);
                setSalesSent(false);
              }}
              className="rounded-xl border border-[#c9a24d]/50 bg-[#faf6eb] px-3 py-1.5 text-xs font-bold text-[#6f4f0b] hover:bg-[#f6eed7]"
            >
              Request Custom Enterprise Quote
            </button>
          </div>
        </div>

        <div className="w-full max-w-sm rounded-2xl border border-emerald-200 bg-emerald-50/70 p-3.5 text-xs">
          <div className="flex items-center justify-between gap-2 font-bold text-[#062116]">
            <span className="flex items-center gap-1.5">
              <Calculator className="h-3.5 w-3.5 text-emerald-700" />
              Interactive Team Sizing Model
            </span>
            <span className="font-mono text-emerald-800">{String(teamSeats)} employees</span>
          </div>
          <input
            type="range"
            min={5}
            max={500}
            step={5}
            value={teamSeats}
            onChange={(e) => setTeamSeats(Number(e.target.value))}
            aria-label="Organization employee count"
            className="mt-2 w-full accent-[#062116]"
          />
          <div className="mt-1.5 flex items-center justify-between text-[11px] text-emerald-950/80">
            <span>Est. {monthlyChecksEstimate.toLocaleString()} checks/mo</span>
            <span>
              Fit: <strong>{recommendedTier}</strong> (~${annualRiskReduction.toLocaleString()}/yr
              baseline)
            </span>
          </div>
          <div className="mt-1 text-[10px] text-emerald-900/65">
            Illustrative planning formula: 450 checks/seat/mo · $180/seat phishing risk baseline
          </div>
        </div>
      </div>

      {/* 3 Plan Cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {PLANS.map((plan) => {
          const isCurrent = currentPlan === plan.id;
          const isEnterprise = plan.id === "enterprise";
          const displayUsd =
            plan.monthlyUsd === 0
              ? 0
              : annualBilling
                ? Math.round(plan.monthlyUsd * 0.8)
                : plan.monthlyUsd;

          return (
            <div
              key={plan.id}
              className={`flex flex-col justify-between rounded-2xl border p-5 transition ${
                isCurrent
                  ? "border-[#c9a24d] bg-gradient-to-b from-[#faf6eb] to-white shadow-md ring-1 ring-[#c9a24d]/40"
                  : isEnterprise
                    ? "border-emerald-900/25 bg-white hover:border-emerald-700/50"
                    : "border-slate-200 bg-white hover:border-slate-300"
              }`}
            >
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-sm font-extrabold text-[#062116]">
                    {isEnterprise ? (
                      <Crown className="h-4 w-4 text-[#b38422]" />
                    ) : plan.id === "pro" ? (
                      <Sparkles className="h-4 w-4 text-emerald-700" />
                    ) : (
                      <Shield className="h-4 w-4 text-slate-500" />
                    )}
                    <span>{plan.name}</span>
                  </span>
                  {isCurrent ? (
                    <span className="rounded-full bg-emerald-700 px-2.5 py-0.5 text-[10px] font-bold text-white">
                      Active
                    </span>
                  ) : (
                    plan.badge && (
                      <span className="rounded-full bg-[#062116] px-2.5 py-0.5 text-[10px] font-bold text-[#e5c97b]">
                        {plan.badge}
                      </span>
                    )
                  )}
                </div>

                <div className="mt-3 flex items-baseline gap-1.5">
                  <span className="text-3xl font-extrabold text-[#062116]">${String(displayUsd)}</span>
                  <span className="text-xs text-slate-500">
                    {plan.cadence}
                    {annualBilling && plan.monthlyUsd > 0 ? " (billed yearly)" : ""}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] font-bold text-emerald-700">
                  {plan.quota}
                </div>
                <p className="mt-2 text-xs leading-relaxed text-slate-600">{plan.desc}</p>

                <ul className="mt-4 space-y-2 border-t border-slate-100 pt-3.5 text-xs text-slate-700">
                  {plan.features.map((feat) => (
                    <li key={feat} className="flex items-start gap-2">
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <button
                type="button"
                disabled={!isAdmin || isCurrent}
                onClick={() => onSelectPlan(plan.id)}
                className={`mt-5 w-full rounded-xl py-2.5 text-xs font-bold transition ${
                  isCurrent
                    ? "border border-[#c9a24d] bg-[#fcf6e3] text-[#5c4209]"
                    : isAdmin
                      ? "bg-[#062116] text-white hover:bg-[#0d3b26]"
                      : "cursor-not-allowed bg-slate-100 text-slate-400"
                }`}
              >
                {isCurrent
                  ? "Current Active Plan"
                  : isAdmin
                    ? `Activate ${plan.name}`
                    : "Admin Required to Switch"}
              </button>
            </div>
          );
        })}
      </div>

      {/* Expandable Comparison Matrix */}
      {showCompare && (
        <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-slate-50/70 p-4">
          <table className="w-full min-w-[640px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                <th className="py-2 pr-4 font-bold">Capability</th>
                <th className="px-3 py-2 text-center font-bold">Starter</th>
                <th className="px-3 py-2 text-center font-bold">Business</th>
                <th className="px-3 py-2 text-center font-bold">Enterprise</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70">
              {COMPARISON_ROWS.map((row) => (
                <tr key={row.feature}>
                  <td className="py-2.5 pr-4 font-semibold text-[#062116]">{row.feature}</td>
                  {(["free", "pro", "enterprise"] as const).map((tier) => {
                    const val = row[tier];
                    return (
                      <td key={tier} className="px-3 py-2.5 text-center">
                        {typeof val === "string" ? (
                          <span className="font-mono font-bold text-[#062116]">{val}</span>
                        ) : val ? (
                          <Check className="mx-auto h-4 w-4 text-emerald-600" />
                        ) : (
                          <Minus className="mx-auto h-4 w-4 text-slate-300" />
                        )}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Enterprise Custom Sales Modal */}
      {salesOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#041910]/60 p-4 backdrop-blur-xs">
          <div className="w-full max-w-md rounded-3xl border border-[#c9a24d]/40 bg-white p-6 shadow-2xl">
            <div className="flex items-start justify-between">
              <div>
                <span className="luxury-gold-badge">Enterprise Licensing</span>
                <h3 className="mt-2 text-lg font-extrabold text-[#062116]">
                  Request Custom Deployment Quote
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSalesOpen(false)}
                className="rounded-xl p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                aria-label="Close enterprise inquiry"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {salesSent ? (
              <div className="mt-4 space-y-3 rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-xs text-emerald-950">
                <div className="font-extrabold">Licensing Inquiry Prepared</div>
                <p>
                  For <strong>{salesEmail || "your organization"}</strong> ({String(teamSeats)}{" "}
                  seats, est. {monthlyChecksEstimate.toLocaleString()} checks/mo): connect with
                  your GuardURL deployment owner or activate <strong>Enterprise Command</strong>{" "}
                  above directly.
                </p>
                <button
                  type="button"
                  onClick={() => setSalesOpen(false)}
                  className="w-full rounded-xl bg-[#062116] py-2 font-bold text-white"
                >
                  Done
                </button>
              </div>
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  setSalesSent(true);
                }}
                className="mt-4 space-y-3 text-xs"
              >
                <div>
                  <label className="mb-1 block font-bold text-slate-600">Work Email</label>
                  <input
                    type="email"
                    required
                    value={salesEmail}
                    onChange={(e) => setSalesEmail(e.target.value)}
                    placeholder="security@company.com"
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 outline-none focus:border-emerald-700"
                  />
                </div>
                <div>
                  <label className="mb-1 block font-bold text-slate-600">
                    Deployment Requirements (Optional)
                  </label>
                  <textarea
                    rows={3}
                    value={salesNote}
                    onChange={(e) => setSalesNote(e.target.value)}
                    placeholder="Dedicated cloud deployment, custom SLA, Okta directory sync..."
                    className="w-full rounded-xl border border-slate-300 px-3 py-2 outline-none focus:border-emerald-700"
                  />
                </div>
                <button
                  type="submit"
                  className="w-full rounded-xl bg-[#062116] py-2.5 font-bold text-white hover:bg-[#0d3b26]"
                >
                  Generate Enterprise Summary
                </button>
              </form>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
