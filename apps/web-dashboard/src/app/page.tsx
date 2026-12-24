"use client";

import { Suspense, useCallback, useEffect, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { AlertTriangle } from "lucide-react";
import { AuthSessionModal } from "@/components/AuthSessionModal";
import { ControlPlaneConsoleView } from "@/components/ControlPlaneConsoleView";
import { InfraContractsView } from "@/components/InfraContractsView";
import { LiveThreatFeedView } from "@/components/LiveThreatFeedView";
import { MlObservatoryView } from "@/components/MlObservatoryView";
import { Navbar, type ActiveTab } from "@/components/Navbar";
import { SecurityCopilotView } from "@/components/SecurityCopilotView";
import { SiteFooter } from "@/components/SiteFooter";
import { ThreatHubView } from "@/components/ThreatHubView";
import { UrlScannerView } from "@/components/UrlScannerView";
import {
  bootstrapOrRestoreSession,
  clearActiveSession,
  saveActiveSession,
} from "@/lib/authSession";
import type {
  AuthSessionResponse,
  ContractTopicItem,
  InfraStatusPayload,
  OverviewPayload,
} from "@/types/workbench";

function parseTabParam(raw: string | null): ActiveTab {
  if (
    raw === "scanner" ||
    raw === "live" ||
    raw === "copilot" ||
    raw === "intel" ||
    raw === "governance" ||
    raw === "observatory" ||
    raw === "infra"
  ) {
    return raw;
  }
  return "scanner";
}

function HomePageContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const tabQuery = searchParams.get("tab");
  const [activeTab, setActiveTab] = useState<ActiveTab>(() => parseTabParam(tabQuery));
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [infra, setInfra] = useState<InfraStatusPayload | null>(null);
  const [contracts, setContracts] = useState<ContractTopicItem[]>([]);
  const [refreshingInfra, setRefreshingInfra] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [session, setSession] = useState<AuthSessionResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState<boolean>(false);
  const [rateLimitRemaining, setRateLimitRemaining] = useState<number | null>(null);
  const [protectionOnline, setProtectionOnline] = useState<boolean>(false);
  const [externalScanUrl, setExternalScanUrl] = useState<string | null>(null);

  useEffect(() => {
    setActiveTab(parseTabParam(tabQuery));
  }, [tabQuery]);

  const handleTabChange = useCallback(
    (nextTab: ActiveTab) => {
      setActiveTab(nextTab);
      const targetUrl = nextTab === "scanner" ? "/" : `/?tab=${nextTab}`;
      router.replace(targetUrl, { scroll: false });
      if (typeof window !== "undefined") {
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    },
    [router],
  );

  const fetchInfra = useCallback(async () => {
    setRefreshingInfra(true);
    try {
      const resp = await fetch("/api/v1/infra/status");
      if (!resp.ok) {
        throw new Error(`Status service returned HTTP ${String(resp.status)}`);
      }
      const data = (await resp.json()) as InfraStatusPayload;
      setInfra(data);
    } finally {
      setRefreshingInfra(false);
    }
  }, []);

  useEffect(() => {
    const bootstrapPlatform = async () => {
      try {
        const cpHealthPromise = fetch("/gateway/health")
          .then((res) => res.ok)
          .catch(() => false);

        const [cpAlive, authOutcome, ovRes, infRes, conRes] = await Promise.all([
          cpHealthPromise,
          bootstrapOrRestoreSession(),
          fetch("/api/v1/overview"),
          fetch("/api/v1/infra/status"),
          fetch("/api/v1/contracts"),
        ]);

        setProtectionOnline(cpAlive || Boolean(authOutcome.session));

        if (authOutcome.session) {
          setSession(authOutcome.session);
          setRateLimitRemaining(authOutcome.session.principal.rate_limit_rpm);
        }
        if (authOutcome.ssoError) {
          setLoadError(authOutcome.ssoError);
        }

        if (!ovRes.ok || !infRes.ok || !conRes.ok) {
          throw new Error("Protection analytics engine is momentarily unavailable");
        }
        const ovData = (await ovRes.json()) as OverviewPayload;
        const infData = (await infRes.json()) as InfraStatusPayload;
        const conData = (await conRes.json()) as ContractTopicItem[];
        setOverview(ovData);
        setInfra(infData);
        setContracts(conData);
      } catch (err) {
        setLoadError(
          err instanceof Error
            ? err.message
            : "GuardURL security engine is currently starting up.",
        );
      }
    };
    void bootstrapPlatform();
  }, []);

  return (
    <div className="min-h-screen flex flex-col">
      <Navbar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        protectionOnline={protectionOnline}
        session={session}
        rateLimitRemaining={rateLimitRemaining}
        onOpenAuth={() => {
          setAuthModalOpen(true);
        }}
      />

      <AuthSessionModal
        open={authModalOpen}
        onClose={() => {
          setAuthModalOpen(false);
        }}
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

      <main className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
        {loadError && (
          <div className="editorial-card mb-6 border-rose-200 bg-rose-50 p-4 text-sm text-rose-900">
            <div className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-600" />
              <div>
                <div className="font-bold">Service Connection Notice</div>
                <p className="mt-1 text-xs text-rose-800">{loadError}</p>
              </div>
            </div>
          </div>
        )}

        {!overview && !loadError && (
          <div className="grid grid-cols-1 gap-6">
            <div className="h-64 animate-pulse rounded-3xl bg-emerald-950/10" />
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="h-64 animate-pulse rounded-3xl bg-white shadow-sm" />
              <div className="h-64 animate-pulse rounded-3xl bg-white shadow-sm" />
            </div>
          </div>
        )}

        {overview && activeTab === "scanner" && (
          <UrlScannerView
            overview={overview}
            session={session}
            externalUrl={externalScanUrl}
            onConsumedExternalUrl={() => setExternalScanUrl(null)}
            onRateLimitUpdate={setRateLimitRemaining}
            onOpenAuth={() => {
              setAuthModalOpen(true);
            }}
          />
        )}

        {overview && activeTab === "live" && (
          <LiveThreatFeedView
            session={session}
            onOpenAuth={() => {
              setAuthModalOpen(true);
            }}
            onGoToScanner={(targetUrl) => {
              if (targetUrl) {
                setExternalScanUrl(targetUrl);
              }
              handleTabChange("scanner");
            }}
          />
        )}

        {overview && activeTab === "copilot" && (
          <SecurityCopilotView
            session={session}
            onOpenAuth={() => {
              setAuthModalOpen(true);
            }}
          />
        )}

        {overview && activeTab === "intel" && (
          <ThreatHubView
            session={session}
            onOpenAuth={() => {
              setAuthModalOpen(true);
            }}
          />
        )}

        {overview && activeTab === "governance" && (
          <ControlPlaneConsoleView
            session={session}
            onOpenAuth={() => {
              setAuthModalOpen(true);
            }}
            onPlanUpdated={(planTier, rateLimitRpm) => {
              setRateLimitRemaining(rateLimitRpm);
              setSession((prev) => {
                if (!prev) return prev;
                const next = {
                  ...prev,
                  principal: {
                    ...prev.principal,
                    plan_tier: planTier,
                    rate_limit_rpm: rateLimitRpm,
                  },
                };
                saveActiveSession(next);
                return next;
              });
            }}
          />
        )}

        {overview && activeTab === "observatory" && (
          <MlObservatoryView overview={overview} accessToken={session?.access_token} />
        )}

        {infra && activeTab === "infra" && (
          <InfraContractsView
            infra={infra}
            contracts={contracts}
            onRefreshInfra={fetchInfra}
            refreshing={refreshingInfra}
          />
        )}
      </main>

      <SiteFooter />
    </div>
  );
}

export default function HomePage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto max-w-[1400px] px-4 py-12 sm:px-6 lg:px-8">
          <div className="h-64 animate-pulse rounded-3xl bg-emerald-950/10" />
        </div>
      }
    >
      <HomePageContent />
    </Suspense>
  );
}
