"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  CheckCircle2,
  EyeOff,
  KeyRound,
  Loader2,
  Lock,
  Network,
  ShieldCheck,
  ShieldHalf,
  UserCheck,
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

interface ProbeCheckResult {
  name: string;
  passed: boolean;
  detail: string;
}

const DEFENSE_LAYERS = [
  {
    icon: Network,
    title: "Internal Company Network Shield",
    desc: "Every website check refuses private office networks, local machine addresses, and cloud account endpoints before any connection leaves GuardURL.",
  },
  {
    icon: Lock,
    title: "Zero-Trust Workspace Isolation",
    desc: "Organization IDs are read solely from cryptographically verified tokens. Clients cannot override or forge another company's workspace identifier.",
  },
  {
    icon: EyeOff,
    title: "Automatic Credential & Secret Redaction",
    desc: "Any embedded passwords, bearer secrets, or sensitive query parameters inside pasted links are masked automatically before security logging.",
  },
  {
    icon: UserCheck,
    title: "Role-Based Access & Rate Guardrails",
    desc: "Admins, Analysts, and Read-Only Auditors receive strict permission scopes paired with subscription-tier rate quotas (60 / 600 / 5,000 checks/min).",
  },
  {
    icon: ShieldHalf,
    title: "Isolated Remote Page Rules",
    desc: "When deep page inspection is enabled, browsers run non-root without local permissions, file downloads, or access to internal company clusters.",
  },
  {
    icon: KeyRound,
    title: "Advisory-Only AI Safeguard",
    desc: "Security Copilot explains threats and drafts incident checklists without ever having authority to override security verdicts or domain policies.",
  },
];

export default function TrustCenterPage() {
  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [rateLimitRemaining, setRateLimitRemaining] = useState<number | null>(null);
  const [protectionOnline, setProtectionOnline] = useState<boolean>(false);

  const [probing, setProbing] = useState<boolean>(false);
  const [probeResults, setProbeResults] = useState<ProbeCheckResult[]>([]);

  useEffect(() => {
    void bootstrapOrRestoreSession().then(({ session: restored }) => {
      if (restored) {
        setSession(restored);
        setRateLimitRemaining(restored.principal.rate_limit_rpm);
        setProtectionOnline(true);
      }
    });
  }, []);

  const runLiveSecurityChecks = async () => {
    setProbing(true);
    const checks: ProbeCheckResult[] = [];

    let probeToken = session?.access_token ?? null;
    if (!probeToken) {
      try {
        const sRes = await fetch("/gateway/api/v1/auth/session", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ demo_profile: "soc_analyst" }),
        });
        if (sRes.ok) {
          const sJson = (await sRes.json()) as AuthSessionResponse;
          probeToken = sJson.access_token;
        }
      } catch {
        // leave null
      }
    }

    try {
      const ssrfHeaders: Record<string, string> = { "Content-Type": "application/json" };
      if (probeToken) {
        ssrfHeaders.Authorization = `Bearer ${probeToken}`;
      }
      const ssrfRes = await fetch("/api/v1/deep-scan", {
        method: "POST",
        headers: ssrfHeaders,
        body: JSON.stringify({ url: "http://127.0.0.1:8080/admin" }),
      });
      const ssrfJson = (await ssrfRes.json()) as {
        enrichment?: { dns?: { status?: string } };
        final_verdict?: string;
      };
      const blocked = ssrfJson.enrichment?.dns?.status === "blocked";
      checks.push({
        name: "Internal Network Shield",
        passed: ssrfRes.ok && blocked,
        detail: blocked
          ? "Verified: private internal addresses are blocked automatically."
          : "Unexpected response on private address check.",
      });
    } catch {
      checks.push({
        name: "Internal Network Shield",
        passed: false,
        detail: "Deep-scan shield check unreachable.",
      });
    }

    try {
      const copRes = await fetch("/copilot/healthz");
      const copJson = (await copRes.json()) as { advisory_only?: boolean; status?: string };
      checks.push({
        name: "AI Copilot Advisory Lock",
        passed: copRes.ok && copJson.advisory_only === true,
        detail:
          copJson.advisory_only === true
            ? "Verified active: Copilot runs in read-only advisory mode."
            : "Unable to confirm advisory flag.",
      });
    } catch {
      checks.push({
        name: "AI Copilot Advisory Lock",
        passed: false,
        detail: "Copilot service unreachable.",
      });
    }

    try {
      const unauthCop = await fetch("/copilot/v1/copilot/playbooks");
      checks.push({
        name: "Zero-Trust Token Enforcement",
        passed: unauthCop.status === 401,
        detail:
          unauthCop.status === 401
            ? "Verified: unauthenticated requests rejected with HTTP 401."
            : `Unexpected HTTP ${String(unauthCop.status)}`,
      });
    } catch {
      checks.push({
        name: "Zero-Trust Token Enforcement",
        passed: false,
        detail: "Auth boundary probe failed.",
      });
    }

    setProbeResults(checks);
    setProbing(false);
  };

  return (
    <div className="min-h-screen flex flex-col">
      <Navbar
        activeTab="trust"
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
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <span className="luxury-gold-badge">Zero-Trust Defense Architecture</span>
              <h1 className="mt-2.5 text-2xl font-extrabold tracking-tight sm:text-3xl">
                GuardURL Security &amp; Trust Center
              </h1>
              <p className="mt-1 max-w-2xl text-sm text-emerald-100/85">
                Designed from the ground up with multi-layered tenant boundaries, network
                isolation, and verifiable security invariants.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={probing}
                onClick={() => void runLiveSecurityChecks()}
                className="inline-flex items-center gap-2 rounded-xl bg-[#e5c97b] px-4 py-2.5 text-xs font-extrabold text-[#062116] shadow-sm hover:brightness-105 disabled:opacity-60"
              >
                {probing ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> Running Self-Checks…
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4" /> Verify Live Defense Shields
                  </>
                )}
              </button>
              <Link
                href="/?tab=governance"
                className="inline-flex items-center rounded-xl border border-white/25 bg-white/10 px-4 py-2.5 text-xs font-bold text-white hover:bg-white/20"
              >
                Manage Plans &amp; Keys
              </Link>
            </div>
          </div>
        </section>

        {probeResults.length > 0 && (
          <section className="editorial-card p-6">
            <h2 className="text-base font-extrabold text-[#062116]">
              Live Security Verification Results
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
              {probeResults.map((res) => (
                <div
                  key={res.name}
                  className={`rounded-2xl border p-4 text-xs ${
                    res.passed
                      ? "border-emerald-200 bg-emerald-50/75 text-emerald-950"
                      : "border-amber-200 bg-amber-50 text-amber-950"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-extrabold">
                    <span>{res.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                        res.passed ? "bg-emerald-700 text-white" : "bg-amber-700 text-white"
                      }`}
                    >
                      {res.passed ? "VERIFIED" : "CHECK"}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] opacity-90">{res.detail}</p>
                </div>
              ))}
            </div>
          </section>
        )}

        <section className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
          {DEFENSE_LAYERS.map((layer) => {
            const Icon = layer.icon;
            return (
              <div key={layer.title} className="editorial-card flex flex-col justify-between p-6">
                <div>
                  <span className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#062116] text-[#e5c97b]">
                    <Icon className="h-5 w-5" />
                  </span>
                  <h3 className="mt-4 text-base font-extrabold text-[#062116]">{layer.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-600">{layer.desc}</p>
                </div>
                <div className="mt-4 flex items-center gap-1.5 text-[11px] font-bold text-emerald-700">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>Active Protection Layer</span>
                </div>
              </div>
            );
          })}
        </section>
      </main>

      <SiteFooter />
    </div>
  );
}
