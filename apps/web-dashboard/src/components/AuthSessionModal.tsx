"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Building2,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Crown,
  ExternalLink,
  HelpCircle,
  KeyRound,
  Lock,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  UserCheck,
  X,
} from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";
import type {
  AuthProviderMeta,
  AuthProvidersSummary,
  WorkspaceDirectoryInfo,
} from "@/lib/authSession";
import type { AuthSessionResponse } from "@/types/workbench";

interface AuthSessionModalProps {
  open: boolean;
  onClose: () => void;
  session: AuthSessionResponse | null;
  onAuthenticated: (sess: AuthSessionResponse) => void;
  onSignOut: () => void;
}

type AuthTab = "login" | "register" | "access";
type SsoProviderId = "google" | "github" | "okta";

const QUICK_ROLES: Array<{
  id: "soc_admin" | "soc_analyst" | "tenant_b_viewer";
  title: string;
  org: string;
  roleLabel: string;
  desc: string;
  style: string;
}> = [
  {
    id: "soc_admin",
    title: "Enterprise Admin",
    org: "GuardURL Demo SOC",
    roleLabel: "Admin",
    desc: "Full control: manage workspace plans, API keys, teammate roles, and rules",
    style: "border-[#c9a24d]/45 bg-[#faf6eb] hover:bg-[#f6eed7]",
  },
  {
    id: "soc_analyst",
    title: "Security Analyst",
    org: "GuardURL Demo SOC",
    roleLabel: "Analyst",
    desc: "Inspect links, manage allow/block lists, and submit verdict reviews",
    style: "border-emerald-200 bg-emerald-50/75 hover:bg-emerald-50",
  },
  {
    id: "tenant_b_viewer",
    title: "ACME Read-Only Auditor",
    org: "ACME FinTech Group",
    roleLabel: "Viewer",
    desc: "View workspace reports only (cannot run new scans or alter security rules)",
    style: "border-slate-200 bg-slate-50 hover:bg-slate-100",
  },
];

function ProviderLogo({ id }: { id: SsoProviderId }) {
  if (id === "google") {
    return (
      <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0" aria-hidden="true">
        <path
          fill="#4285F4"
          d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47a5.54 5.54 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.54-5.17 3.54-8.87Z"
        />
        <path
          fill="#34A853"
          d="M12 24c3.24 0 5.95-1.07 7.94-2.86l-3.88-3c-1.07.72-2.44 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.96H1.28v3.1A12 12 0 0 0 12 24Z"
        />
        <path
          fill="#FBBC05"
          d="M5.28 14.33a7.2 7.2 0 0 1 0-4.66v-3.1H1.28a12 12 0 0 0 0 10.86l4-3.1Z"
        />
        <path
          fill="#EA4335"
          d="M12 4.75c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0 7.31 0 3.25 2.69 1.28 6.57l4 3.1C6.23 6.86 8.88 4.75 12 4.75Z"
        />
      </svg>
    );
  }
  if (id === "github") {
    return (
      <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0 fill-current" aria-hidden="true">
        <path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.11.79-.25.79-.55v-2.16c-3.22.7-3.9-1.36-3.9-1.36-.52-1.34-1.28-1.7-1.28-1.7-1.05-.72.08-.71.08-.71 1.16.08 1.77 1.2 1.77 1.2 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.57-.29-5.27-1.29-5.27-5.72 0-1.26.45-2.3 1.19-3.11-.12-.29-.52-1.47.11-3.07 0 0 .97-.31 3.18 1.19a11.06 11.06 0 0 1 5.79 0c2.21-1.5 3.18-1.19 3.18-1.19.63 1.6.23 2.78.11 3.07.74.81 1.19 1.85 1.19 3.11 0 4.44-2.71 5.42-5.29 5.71.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.55A11.5 11.5 0 0 0 12 .5Z" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0" aria-hidden="true">
      <circle cx="12" cy="12" r="9.5" fill="none" stroke="#007DC1" strokeWidth="4.5" />
    </svg>
  );
}

const PROVIDER_META: Record<SsoProviderId, { label: string; brandName: string }> = {
  google: { label: "Google", brandName: "Google Workspace SSO" },
  github: { label: "GitHub", brandName: "GitHub Organization SSO" },
  okta: { label: "Okta SSO", brandName: "Okta Enterprise OIDC" },
};

export function AuthSessionModal({
  open,
  onClose,
  session,
  onAuthenticated,
  onSignOut,
}: AuthSessionModalProps) {
  const [authTab, setAuthTab] = useState<AuthTab>("login");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [showAdminGuide, setShowAdminGuide] = useState<boolean>(false);

  const [providersInfo, setProvidersInfo] = useState<AuthProvidersSummary | null>(null);
  const [selectedSsoProvider, setSelectedSsoProvider] = useState<SsoProviderId | null>(null);
  const [ssoMode, setSsoMode] = useState<"join" | "create">("join");
  const [ssoWorkspaceSlug, setSsoWorkspaceSlug] = useState<string>("demo-soc");
  const [ssoEmailInput, setSsoEmailInput] = useState<string>("");
  const [ssoNewOrgName, setSsoNewOrgName] = useState<string>("");
  const [ssoNewOrgPlan, setSsoNewOrgPlan] = useState<"free" | "pro" | "enterprise">("enterprise");
  const [showOAuthSetup, setShowOAuthSetup] = useState<boolean>(false);
  const [copiedRedirect, setCopiedRedirect] = useState<boolean>(false);

  const [loginEmail, setLoginEmail] = useState<string>("");
  const [loginPassword, setLoginPassword] = useState<string>("");

  const [orgName, setOrgName] = useState<string>("");
  const [orgPlan, setOrgPlan] = useState<"free" | "pro" | "enterprise">("enterprise");
  const [regEmail, setRegEmail] = useState<string>("");
  const [regPassword, setRegPassword] = useState<string>("");

  const [apiKeyInput, setApiKeyInput] = useState<string>("");
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<boolean>(false);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    void fetch("/gateway/api/v1/auth/providers")
      .then(async (res) => (res.ok ? ((await res.json()) as AuthProvidersSummary) : null))
      .then((data) => {
        if (!cancelled && data) {
          setProvidersInfo(data);
          if (data.allow_demo_auth) {
            setLoginEmail((prev) => prev || "admin@demo-soc.guardurl.local");
            setLoginPassword((prev) => prev || "GuardURL-Demo-2026!");
          }
        }
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [open, session?.principal.tenant_slug]);

  const currentWorkspaceAdmins = useMemo(() => {
    if (!providersInfo?.workspaces || !session) return [];
    const match = providersInfo.workspaces.find((w) => w.slug === session.principal.tenant_slug);
    return match?.admin_emails ?? [];
  }, [providersInfo, session]);

  const selectedWorkspaceObj: WorkspaceDirectoryInfo | undefined = useMemo(() => {
    return (providersInfo?.workspaces ?? []).find((w) => w.slug === ssoWorkspaceSlug);
  }, [providersInfo, ssoWorkspaceSlug]);

  if (!open) return null;

  const postAuth = async (
    primaryUrl: string,
    payload: Record<string, string>,
    fallbackUrl?: string,
  ) => {
    setSubmitting(true);
    setAuthError(null);
    setRevealedKey(null);
    try {
      let resp = await fetch(primaryUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (resp.status >= 500 && fallbackUrl) {
        resp = await fetch(fallbackUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      }
      const body = (await resp.json().catch(() => ({}))) as Partial<AuthSessionResponse> & {
        detail?: string;
      };
      if (!resp.ok || !body.access_token || !body.principal) {
        throw new Error(
          body.detail ?? `Unable to sign in right now (code ${String(resp.status)}). Try again.`,
        );
      }
      const fullSess = body as AuthSessionResponse;
      onAuthenticated(fullSess);
      setSelectedSsoProvider(null);
      if (fullSess.initial_api_key) {
        setRevealedKey(fullSess.initial_api_key);
      } else {
        onClose();
      }
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : "Authentication service is momentarily unavailable.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyKey = async () => {
    if (!revealedKey) return;
    await navigator.clipboard.writeText(revealedKey).catch(() => undefined);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 1800);
  };

  const launchRealOAuthRedirect = (providerId: SsoProviderId) => {
    const params = new URLSearchParams({
      workspace_mode: ssoMode,
    });
    if (ssoMode === "join" && ssoWorkspaceSlug) {
      params.set("tenant_slug", ssoWorkspaceSlug);
    }
    if (ssoMode === "create") {
      if (ssoNewOrgName.trim()) {
        params.set("organization_name", ssoNewOrgName.trim());
      }
      params.set("plan_tier", ssoNewOrgPlan);
    }
    window.location.assign(
      `/gateway/api/v1/auth/oauth2/authorize/${providerId}?${params.toString()}`,
    );
  };

  const handleProviderButtonClick = (providerId: SsoProviderId) => {
    setAuthError(null);
    const meta: AuthProviderMeta | undefined = providersInfo?.providers?.[providerId];
    if (meta?.configured && ssoMode === "join" && selectedSsoProvider === null) {
      // Real Google / GitHub / Okta credentials configured: trigger live OAuth2 redirect immediately!
      launchRealOAuthRedirect(providerId);
      return;
    }
    setSelectedSsoProvider((prev) => (prev === providerId ? null : providerId));
  };

  const activeProviderMeta = selectedSsoProvider
    ? providersInfo?.providers?.[selectedSsoProvider]
    : undefined;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#041910]/65 p-4 backdrop-blur-md">
      <div className="luxury-vault-card max-h-[92vh] w-full max-w-2xl overflow-y-auto">
        <div className="border-b border-[#c9a24d]/30 bg-gradient-to-r from-[#041910] via-[#092b1c] to-[#11422c] px-6 py-5 text-white">
          <div className="flex items-start justify-between gap-4">
            <BrandLogo darkSurface />
            <button
              type="button"
              onClick={() => {
                setAuthError(null);
                onClose();
              }}
              className="rounded-xl border border-white/15 bg-white/10 p-1.5 text-emerald-100 hover:bg-white/20"
              aria-label="Close sign-in window"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <p className="mt-2.5 text-xs text-emerald-100/80">
            Enterprise identity &amp; workspace access: sign in with Corporate SSO, work
            credentials, or create your own organization where you hold Admin ownership.
          </p>
        </div>

        <div className="p-6">
          {/* Active Session + Explicit "Who is Admin?" Clarity Banner */}
          {session && (
            <div className="mb-4 rounded-2xl border border-emerald-200 bg-emerald-50/85 p-3.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2 font-bold text-[#062116]">
                    <ShieldCheck className="h-4 w-4 text-emerald-700" />
                    <span>{session.principal.actor_id}</span>
                    <span className="rounded-md bg-[#062116] px-2 py-0.5 text-[10px] font-bold text-[#e5c97b]">
                      {session.principal.role === "ADMIN" ? "WORKSPACE ADMIN" : session.principal.role}
                    </span>
                    {session.principal.plan_tier && (
                      <span className="luxury-gold-badge uppercase">
                        {session.principal.plan_tier}
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-emerald-900/80">
                    Organization:{" "}
                    <strong>
                      {session.principal.tenant_name ?? session.principal.tenant_slug}
                    </strong>{" "}
                    · Allowance: {session.principal.rate_limit_rpm.toLocaleString()} checks/min
                  </div>
                  <div className="text-[11px] text-emerald-900/80">
                    {session.principal.role === "ADMIN" ? (
                      <span className="inline-flex items-center gap-1 font-semibold text-[#5c4209]">
                        <Crown className="h-3 w-3 text-[#b38422]" /> You are an Admin of this
                        workspace.
                      </span>
                    ) : (
                      <span>
                        Workspace Admin(s):{" "}
                        <strong>
                          {currentWorkspaceAdmins.length > 0
                            ? currentWorkspaceAdmins.join(", ")
                            : "Workspace Creator"}
                        </strong>
                      </span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    onSignOut();
                    onClose();
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-rose-300 bg-white px-3 py-1.5 font-semibold text-rose-700 hover:bg-rose-50"
                >
                  <ShieldOff className="h-3.5 w-3.5" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}

          {/* Always-Accessible "Who is Admin?" Disclosure */}
          <div className="mb-4 rounded-2xl border border-slate-200/80 bg-slate-50/75 px-3.5 py-2.5 text-xs">
            <button
              type="button"
              onClick={() => setShowAdminGuide((v) => !v)}
              className="flex w-full items-center justify-between gap-2 text-left font-bold text-[#062116]"
            >
              <span className="inline-flex items-center gap-1.5">
                <HelpCircle className="h-3.5 w-3.5 text-emerald-700" />
                <span>Who is the Workspace Admin, and how do I become Admin?</span>
              </span>
              {showAdminGuide ? (
                <ChevronUp className="h-3.5 w-3.5 text-slate-400" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              )}
            </button>
            {showAdminGuide && (
              <ul className="mt-2 space-y-1.5 border-t border-slate-200/80 pt-2 text-[11px] leading-relaxed text-slate-600">
                <li>
                  • <strong>New Organization Ownership:</strong> Whenever you register a company via{" "}
                  <strong>Create Account</strong> or select{" "}
                  <strong>Create My Workspace</strong> under SSO, <strong>your account</strong>{" "}
                  automatically becomes the <strong>Admin</strong>.
                </li>
                <li>
                  • <strong>Joining an Existing Org:</strong> For security, new SSO teammates
                  joining an existing workspace start as <strong>Analyst</strong> (never auto-granted
                  Admin) until promoted by an existing Admin inside{" "}
                  <strong>Plans &amp; Keys → Team Directory</strong>.
                </li>
                <li>
                  • <strong>Local Sandbox Workspace:</strong>{" "}
                  <span className="font-mono">admin@demo-soc.guardurl.local</span> is pre-seeded as
                  the Admin of <span className="font-mono">demo-soc</span>;{" "}
                  <span className="font-mono">analyst@demo-soc.guardurl.local</span> is an Analyst.
                </li>
              </ul>
            )}
          </div>

          {revealedKey && (
            <div className="mb-5 rounded-2xl border border-[#c9a24d] bg-[#fcf6e3] p-4 text-xs text-[#4b3608] shadow-sm">
              <div className="flex items-center justify-between gap-2 font-bold">
                <span className="flex items-center gap-1.5">
                  <Sparkles className="h-4 w-4 text-[#b38422]" />
                  Workspace Created — You Are Workspace Admin
                </span>
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg bg-[#062116] px-2.5 py-1 text-[11px] font-semibold text-white"
                >
                  Open Workspace
                </button>
              </div>
              <p className="mt-1 text-[11px] text-[#725312]">
                Save this secret API key in your password manager now. For your protection, it is
                never displayed again.
              </p>
              <div className="mt-2.5 flex items-center gap-2 rounded-xl border border-[#c9a24d]/45 bg-white px-3 py-2 font-mono text-xs text-slate-900">
                <span className="flex-1 break-all">{revealedKey}</span>
                <button
                  type="button"
                  onClick={() => {
                    void handleCopyKey();
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 font-sans text-[11px] font-semibold text-slate-700 hover:bg-emerald-50"
                >
                  {copiedKey ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  <span>{copiedKey ? "Copied" : "Copy"}</span>
                </button>
              </div>
            </div>
          )}

          <div className="grid grid-cols-3 gap-1 rounded-2xl border border-slate-200 bg-slate-100 p-1 text-xs">
            {(
              [
                { id: "login", label: "Sign In", icon: UserCheck },
                { id: "register", label: "Create Account", icon: Building2 },
                { id: "access", label: "API Key & Roles", icon: KeyRound },
              ] as Array<{ id: AuthTab; label: string; icon: typeof UserCheck }>
            ).map((tab) => {
              const Icon = tab.icon;
              const active = authTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setAuthTab(tab.id);
                    setAuthError(null);
                  }}
                  className={`flex items-center justify-center gap-1.5 rounded-xl py-2 font-semibold transition ${
                    active
                      ? "bg-[#062116] text-white shadow-sm"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  <Icon className={`h-3.5 w-3.5 ${active ? "text-[#e5c97b]" : ""}`} />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {authError && (
            <div className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-800">
              {authError}
            </div>
          )}

          {authTab === "login" && (
            <div className="mt-4 space-y-4">
              {/* Corporate Single Sign-On Buttons */}
              <div>
                <div className="mb-2 flex items-center justify-between text-[11px] font-semibold text-slate-500">
                  <span>Enterprise Single Sign-On (Choose Provider)</span>
                  <span className="font-normal text-slate-400">
                    Google · GitHub · Okta OIDC
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {(["google", "github", "okta"] as const).map((idpId) => {
                    const meta = providersInfo?.providers?.[idpId];
                    const selected = selectedSsoProvider === idpId;
                    const configured = Boolean(meta?.configured);
                    return (
                      <button
                        key={idpId}
                        type="button"
                        disabled={submitting}
                        onClick={() => handleProviderButtonClick(idpId)}
                        className={`flex flex-col items-center justify-center gap-1 rounded-xl border px-3 py-2.5 text-xs font-bold shadow-xs transition disabled:opacity-50 ${
                          selected
                            ? "border-[#c9a24d] bg-[#faf6eb] text-[#062116] ring-1 ring-[#c9a24d]/40"
                            : "border-slate-200 bg-white text-[#062116] hover:border-[#c9a24d] hover:bg-[#faf6eb]"
                        }`}
                      >
                        <span className="flex items-center gap-1.5">
                          <ProviderLogo id={idpId} />
                          <span>{PROVIDER_META[idpId].label}</span>
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[9px] font-semibold ${
                            configured
                              ? "bg-emerald-100 text-emerald-800"
                              : "bg-slate-100 text-slate-500"
                          }`}
                        >
                          {configured ? "Live OAuth" : "Account Chooser"}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Dynamic Provider SSO Chooser / Live OAuth Launchpad */}
              {selectedSsoProvider && (
                <div className="space-y-3 rounded-2xl border border-[#c9a24d]/45 bg-[#fcfaf3] p-4 text-xs">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <ProviderLogo id={selectedSsoProvider} />
                      <div>
                        <div className="font-extrabold text-[#062116]">
                          {PROVIDER_META[selectedSsoProvider].brandName}
                        </div>
                        <div className="text-[11px] text-slate-600">
                          {activeProviderMeta?.configured
                            ? "Live OAuth2 + PKCE verified against external identity provider."
                            : "Local Dev SSO Chooser — real external OAuth requires Client ID/Secret in .env."}
                        </div>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => setSelectedSsoProvider(null)}
                      className="rounded-lg px-2 py-1 text-[11px] font-semibold text-slate-500 hover:bg-slate-200/60"
                    >
                      Close
                    </button>
                  </div>

                  {/* Mode Switch: Join Existing Org vs Create Own Workspace (where YOU = Admin) */}
                  <div className="grid grid-cols-2 gap-1 rounded-xl border border-slate-200 bg-white p-1">
                    <button
                      type="button"
                      onClick={() => setSsoMode("join")}
                      className={`rounded-lg py-1.5 text-[11px] font-bold transition ${
                        ssoMode === "join"
                          ? "bg-[#062116] text-white"
                          : "text-slate-600 hover:bg-slate-50"
                      }`}
                    >
                      Join Existing Workspace
                    </button>
                    <button
                      type="button"
                      onClick={() => setSsoMode("create")}
                      className={`rounded-lg py-1.5 text-[11px] font-bold transition ${
                        ssoMode === "create"
                          ? "bg-[#062116] text-[#e5c97b]"
                          : "text-slate-600 hover:bg-slate-50"
                      }`}
                    >
                      Create My Workspace (Be Admin)
                    </button>
                  </div>

                  {activeProviderMeta?.configured ? (
                    <div className="space-y-3">
                      {ssoMode === "join" ? (
                        <div>
                          <label className="mb-1 block text-[11px] font-bold text-slate-700">
                            Target Organization Workspace
                          </label>
                          <select
                            value={ssoWorkspaceSlug}
                            onChange={(e) => setSsoWorkspaceSlug(e.target.value)}
                            className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900"
                          >
                            {(providersInfo?.workspaces ?? []).map((ws) => (
                              <option key={ws.slug} value={ws.slug}>
                                {ws.name} ({ws.slug})
                              </option>
                            ))}
                          </select>
                        </div>
                      ) : (
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <input
                            type="text"
                            value={ssoNewOrgName}
                            onChange={(e) => setSsoNewOrgName(e.target.value)}
                            placeholder="Your Company Name"
                            className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                          />
                          <select
                            value={ssoNewOrgPlan}
                            onChange={(e) =>
                              setSsoNewOrgPlan(e.target.value as "free" | "pro" | "enterprise")
                            }
                            className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900"
                          >
                            <option value="enterprise">Enterprise (5,000/min)</option>
                            <option value="pro">Business (600/min)</option>
                            <option value="free">Starter (60/min)</option>
                          </select>
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => launchRealOAuthRedirect(selectedSsoProvider)}
                        className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#062116] py-2.5 text-xs font-bold text-white hover:bg-[#0c3c27]"
                      >
                        <ExternalLink className="h-3.5 w-3.5 text-[#e5c97b]" />
                        <span>
                          Continue to {PROVIDER_META[selectedSsoProvider].label} Account Picker
                        </span>
                      </button>
                    </div>
                  ) : providersInfo?.allow_demo_auth === false ? (
                    <div className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-[11px] text-amber-900">
                      Direct local SSO simulation is disabled when{" "}
                      <span className="font-mono">INFERENCE_ALLOW_DEMO_AUTH=false</span>. Set{" "}
                      {activeProviderMeta?.env_keys.join(", ")} in <span className="font-mono">.env</span>{" "}
                      to enable live {PROVIDER_META[selectedSsoProvider].label} OAuth.
                    </div>
                  ) : ssoMode === "join" ? (
                    <div className="space-y-3">
                      <div>
                        <label className="mb-1 block text-[11px] font-bold text-slate-700">
                          Select Workspace Directory
                        </label>
                        <select
                          value={ssoWorkspaceSlug}
                          onChange={(e) => setSsoWorkspaceSlug(e.target.value)}
                          className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900"
                        >
                          {(providersInfo?.workspaces ?? []).map((ws) => (
                            <option key={ws.slug} value={ws.slug}>
                              {ws.name} ({ws.slug}) · Admin:{" "}
                              {ws.admin_emails[0] ?? "Workspace Owner"}
                            </option>
                          ))}
                        </select>
                      </div>

                      {selectedWorkspaceObj && selectedWorkspaceObj.members.length > 0 && (
                        <div>
                          <div className="mb-1.5 text-[11px] font-bold text-slate-700">
                            Pick an Existing Directory Account
                          </div>
                          <div className="space-y-1.5">
                            {selectedWorkspaceObj.members.map((member) => (
                              <button
                                key={`${selectedWorkspaceObj.slug}-${member.email}`}
                                type="button"
                                disabled={submitting}
                                onClick={() => {
                                  void postAuth("/gateway/api/v1/auth/oauth2/exchange", {
                                    provider: selectedSsoProvider,
                                    email: member.email,
                                    tenant_slug: selectedWorkspaceObj.slug,
                                    workspace_mode: "join",
                                  });
                                }}
                                className="flex w-full items-center justify-between gap-2 rounded-xl border border-slate-200 bg-white px-3 py-2 text-left transition hover:border-emerald-600 hover:bg-emerald-50/40"
                              >
                                <div className="min-w-0">
                                  <div className="truncate font-bold text-[#062116]">
                                    {member.email}
                                  </div>
                                  <div className="text-[10px] text-slate-500">
                                    {member.role === "ADMIN"
                                      ? "Workspace Administrator (Full billing, keys & RBAC)"
                                      : member.role === "ANALYST"
                                        ? "Security Analyst (Scans, rules & reviews)"
                                        : "Read-Only Auditor"}
                                  </div>
                                </div>
                                <span
                                  className={`shrink-0 rounded-lg px-2 py-0.5 text-[10px] font-bold ${
                                    member.role === "ADMIN"
                                      ? "bg-[#062116] text-[#e5c97b]"
                                      : "bg-slate-100 text-slate-700"
                                  }`}
                                >
                                  {member.role}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          if (!ssoEmailInput.trim()) return;
                          void postAuth("/gateway/api/v1/auth/oauth2/exchange", {
                            provider: selectedSsoProvider,
                            email: ssoEmailInput.trim(),
                            tenant_slug: ssoWorkspaceSlug,
                            workspace_mode: "join",
                          });
                        }}
                        className="flex gap-2 border-t border-slate-200/80 pt-2.5"
                      >
                        <input
                          type="email"
                          required
                          value={ssoEmailInput}
                          onChange={(e) => setSsoEmailInput(e.target.value)}
                          placeholder={`Or join with your ${PROVIDER_META[selectedSsoProvider].label} email (Analyst)`}
                          className="flex-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-emerald-700"
                        />
                        <button
                          type="submit"
                          disabled={submitting}
                          className="rounded-xl bg-[#062116] px-3.5 py-2 text-xs font-bold text-white hover:bg-[#0d3b26] disabled:opacity-50"
                        >
                          Continue
                        </button>
                      </form>
                    </div>
                  ) : (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        if (!ssoEmailInput.trim() || !ssoNewOrgName.trim()) return;
                        void postAuth("/gateway/api/v1/auth/oauth2/exchange", {
                          provider: selectedSsoProvider,
                          email: ssoEmailInput.trim(),
                          workspace_mode: "create",
                          organization_name: ssoNewOrgName.trim(),
                          plan_tier: ssoNewOrgPlan,
                        });
                      }}
                      className="space-y-2.5"
                    >
                      <input
                        type="email"
                        required
                        value={ssoEmailInput}
                        onChange={(e) => setSsoEmailInput(e.target.value)}
                        placeholder={`Your ${PROVIDER_META[selectedSsoProvider].label} email (you become Admin)`}
                        className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-emerald-700"
                      />
                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                        <input
                          type="text"
                          required
                          minLength={2}
                          value={ssoNewOrgName}
                          onChange={(e) => setSsoNewOrgName(e.target.value)}
                          placeholder="New Organization Name"
                          className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 outline-none focus:border-emerald-700"
                        />
                        <select
                          value={ssoNewOrgPlan}
                          onChange={(e) =>
                            setSsoNewOrgPlan(e.target.value as "free" | "pro" | "enterprise")
                          }
                          className="rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-900"
                        >
                          <option value="enterprise">Enterprise · 5,000/min</option>
                          <option value="pro">Business · 600/min</option>
                          <option value="free">Starter · 60/min</option>
                        </select>
                      </div>
                      <button
                        type="submit"
                        disabled={submitting}
                        className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-[#062116] py-2 text-xs font-bold text-[#e5c97b] hover:bg-[#0d3b26] disabled:opacity-50"
                      >
                        <Crown className="h-3.5 w-3.5" />
                        <span>
                          Create Workspace via {PROVIDER_META[selectedSsoProvider].label} (Admin)
                        </span>
                      </button>
                    </form>
                  )}

                  {/* Honest Setup Guide to Connect Real Google / GitHub / Okta OAuth */}
                  <div className="border-t border-[#c9a24d]/25 pt-2">
                    <button
                      type="button"
                      onClick={() => setShowOAuthSetup((v) => !v)}
                      className="flex items-center gap-1 text-[11px] font-bold text-emerald-800 hover:underline"
                    >
                      <span>
                        {showOAuthSetup ? "Hide" : "Connect real"} {PROVIDER_META[selectedSsoProvider].label}{" "}
                        OAuth App credentials (.env)
                      </span>
                    </button>
                    {showOAuthSetup && activeProviderMeta && (
                      <div className="mt-2 space-y-1.5 rounded-xl border border-slate-200 bg-white p-2.5 text-[11px] text-slate-700">
                        <div>
                          Add in <span className="font-mono font-semibold">.env</span>:{" "}
                          <span className="font-mono text-[#062116]">
                            {activeProviderMeta.env_keys.join(", ")}
                          </span>{" "}
                          and restart <span className="font-mono">control-plane</span>.
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-50 px-2 py-1">
                          <span className="truncate font-mono text-[10px]">
                            Redirect URI: {activeProviderMeta.redirect_uri}
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard
                                .writeText(activeProviderMeta.redirect_uri)
                                .catch(() => undefined);
                              setCopiedRedirect(true);
                              setTimeout(() => setCopiedRedirect(false), 1500);
                            }}
                            className="shrink-0 font-bold text-emerald-700 hover:underline"
                          >
                            {copiedRedirect ? "Copied" : "Copy URI"}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}

              <div className="relative flex items-center py-0.5">
                <div className="flex-grow border-t border-slate-200" />
                <span className="mx-3 shrink text-[11px] font-medium text-slate-400">
                  or sign in with email &amp; password
                </span>
                <div className="flex-grow border-t border-slate-200" />
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void postAuth("/gateway/api/v1/auth/login", {
                    email: loginEmail.trim(),
                    password: loginPassword,
                  });
                }}
                className="space-y-3"
              >
                <div>
                  <label className="mb-1 block text-[11px] font-semibold text-slate-600">
                    Work Email
                  </label>
                  <input
                    type="email"
                    required
                    value={loginEmail}
                    onChange={(e) => setLoginEmail(e.target.value)}
                    placeholder="name@company.com"
                    className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-emerald-600"
                  />
                </div>
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <label className="text-[11px] font-semibold text-slate-600">Password</label>
                    {providersInfo?.allow_demo_auth && (
                      <button
                        type="button"
                        onClick={() => {
                          setLoginEmail("admin@demo-soc.guardurl.local");
                          setLoginPassword("GuardURL-Demo-2026!");
                        }}
                        className="text-[11px] font-semibold text-emerald-700 hover:underline"
                      >
                        Use demo admin credentials
                      </button>
                    )}
                  </div>
                  <input
                    type="password"
                    required
                    value={loginPassword}
                    onChange={(e) => setLoginPassword(e.target.value)}
                    placeholder="Enter password"
                    className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-emerald-600"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#062116] via-[#0c3c27] to-[#13603e] py-2.5 text-xs font-bold text-white shadow-md transition hover:brightness-110 disabled:opacity-50"
                >
                  <Lock className="h-3.5 w-3.5 text-[#e5c97b]" />
                  <span>{submitting ? "Signing In..." : "Sign In"}</span>
                </button>
              </form>
            </div>
          )}

          {authTab === "register" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void postAuth("/gateway/api/v1/auth/register", {
                  organization_name: orgName.trim(),
                  plan_tier: orgPlan,
                  admin_email: regEmail.trim(),
                  password: regPassword,
                });
              }}
              className="mt-4 space-y-3"
            >
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-600">
                  Company or Organization Name
                </label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="Acme Financial Group"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-emerald-600"
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    { id: "free", name: "Starter · Free", quota: "60 checks/min" },
                    { id: "pro", name: "Business · $149/mo", quota: "600 checks/min" },
                    { id: "enterprise", name: "Enterprise · $799", quota: "5,000 checks/min" },
                  ] as const
                ).map((tier) => (
                  <button
                    key={tier.id}
                    type="button"
                    onClick={() => setOrgPlan(tier.id)}
                    className={`rounded-xl border px-3 py-2 text-left text-xs transition ${
                      orgPlan === tier.id
                        ? "border-[#c9a24d] bg-[#faf6eb] font-bold text-[#062116]"
                        : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    <div>{tier.name}</div>
                    <div className="text-[10px] font-normal text-slate-500">{tier.quota}</div>
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <input
                  type="email"
                  required
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  placeholder="you@company.com (becomes Admin)"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-emerald-600"
                />
                <input
                  type="password"
                  required
                  minLength={8}
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  placeholder="Password (min 8 chars)"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 outline-none focus:border-emerald-600"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-[#062116] via-[#0c3c27] to-[#13603e] py-2.5 text-xs font-bold text-white shadow-md transition hover:brightness-110 disabled:opacity-50"
              >
                <Building2 className="h-3.5 w-3.5 text-[#e5c97b]" />
                <span>
                  {submitting
                    ? "Creating Workspace..."
                    : "Create Organization Workspace (You = Admin)"}
                </span>
              </button>
            </form>
          )}

          {authTab === "access" && (
            <div className="mt-4 space-y-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void postAuth(
                    "/gateway/api/v1/auth/session",
                    { api_key: apiKeyInput.trim() },
                    "/fastpath/v1/auth/session",
                  );
                }}
                className="space-y-2.5"
              >
                <label className="block text-xs font-semibold text-slate-700">
                  Connect With Integration API Key
                </label>
                <div className="flex gap-2">
                  <input
                    type="password"
                    value={apiKeyInput}
                    onChange={(e) => setApiKeyInput(e.target.value)}
                    placeholder="Paste gurl_live_... secret key"
                    className="flex-1 rounded-xl border border-slate-300 bg-white px-3.5 py-2 font-mono text-xs text-slate-900 outline-none focus:border-emerald-600"
                  />
                  <button
                    type="submit"
                    disabled={submitting || apiKeyInput.trim().length < 16}
                    className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-bold text-[#e5c97b] hover:brightness-110 disabled:opacity-50"
                  >
                    Connect
                  </button>
                </div>
              </form>

              {providersInfo?.allow_demo_auth !== false && (
                <div className="space-y-2.5">
                  <div className="text-xs font-semibold text-slate-700">
                    Instant Sandbox Persona Switch
                  </div>
                  {QUICK_ROLES.map((opt) => (
                    <button
                      key={opt.id}
                      type="button"
                      disabled={submitting}
                      onClick={() => {
                        void postAuth(
                          "/gateway/api/v1/auth/session",
                          { demo_profile: opt.id },
                          "/fastpath/v1/auth/session",
                        );
                      }}
                      className={`flex w-full items-center justify-between rounded-2xl border p-3.5 text-left transition disabled:opacity-50 ${opt.style}`}
                    >
                      <div>
                        <div className="text-xs font-bold text-slate-900">
                          {opt.title}{" "}
                          <span className="font-normal text-slate-500">· {opt.org}</span>
                        </div>
                        <p className="mt-0.5 text-[11px] text-slate-600">{opt.desc}</p>
                      </div>
                      <span className="rounded-xl bg-[#062116] px-2.5 py-1 text-[11px] font-bold text-[#e5c97b]">
                        {opt.roleLabel}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
