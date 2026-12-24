"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Building2,
  Check,
  Code2,
  Copy,
  CreditCard,
  History,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { StrategicPlansPanel } from "@/components/StrategicPlansPanel";
import type {
  AuditLogItem,
  AuthSessionResponse,
  CreatedApiKeyResponse,
  FeedbackRecordResponse,
  TenantWorkspaceSummary,
} from "@/types/workbench";

interface ControlPlaneConsoleViewProps {
  session: AuthSessionResponse | null;
  onOpenAuth: () => void;
  onPlanUpdated?: (planTier: "free" | "pro" | "enterprise", rateLimitRpm: number) => void;
}

const PLAN_DEFAULT_RPM: Record<"free" | "pro" | "enterprise", number> = {
  free: 60,
  pro: 600,
  enterprise: 5000,
};

type ConsoleTab = "plans" | "keys" | "team" | "audit";
type KeyProfile = "automation" | "scanner" | "viewer";

const ACTION_LABELS: Record<string, string> = {
  "auth.login": "Account Sign-In",
  "auth.oauth2_sso": "Single Sign-On",
  "auth.api_key_exchange": "Integration Key Login",
  "tenant.registered": "Workspace Created",
  "tenant.updated": "Plan Updated",
  "user.created": "Team Member Added",
  "user.role_updated": "Member Role Updated",
  "api_key.created": "API Key Issued",
  "api_key.revoked": "API Key Revoked",
  "policy.upserted": "Domain Rule Updated",
  "policy.deleted": "Domain Rule Removed",
  "feedback.recorded": "Threat Review Saved",
  "workspace.initialized": "Workspace Ready",
};

const SCOPE_LABELS: Record<string, string> = {
  "scan:read": "View Checks",
  "scan:write": "Scan Links",
  "policy:read": "View Rules",
  "policy:write": "Manage Rules",
  "feedback:write": "Review Threats",
  "admin:model": "Engine Controls",
  "admin:bloom": "Threat Cache",
  "tenant:admin": "Workspace Admin",
};

const KEY_PROFILES: Record<KeyProfile, { label: string; desc: string; scopes: string[] }> = {
  automation: {
    label: "Full Security Automation",
    desc: "Recommended for browsers, CI/CD, and automated security workflows.",
    scopes: ["scan:read", "scan:write", "policy:read", "policy:write", "feedback:write"],
  },
  scanner: {
    label: "Link Checking Only",
    desc: "Run instant URL checks and view verdicts without modifying domain rules.",
    scopes: ["scan:read", "scan:write", "policy:read"],
  },
  viewer: {
    label: "Read-Only Auditor",
    desc: "View scan summaries and workspace rules strictly in read-only mode.",
    scopes: ["scan:read", "policy:read"],
  },
};

function friendlyTarget(raw: string): string {
  if (raw.startsWith("tenant:")) return "Organization Settings";
  if (raw.startsWith("api_key:")) return `Key ${raw.slice(8)}`;
  if (raw.startsWith("user:")) return `Member ${raw.slice(5)}`;
  if (raw.startsWith("scan:")) return "Checked Link Review";
  return raw;
}

export function ControlPlaneConsoleView({
  session,
  onOpenAuth,
  onPlanUpdated,
}: ControlPlaneConsoleViewProps) {
  const [subTab, setSubTab] = useState<ConsoleTab>("plans");
  const [workspace, setWorkspace] = useState<TenantWorkspaceSummary | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [feedbackList, setFeedbackList] = useState<FeedbackRecordResponse[]>([]);
  const [loading, setLoading] = useState<boolean>(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [keyProfile, setKeyProfile] = useState<KeyProfile>("automation");
  const [newKeyRpm, setNewKeyRpm] = useState<number>(600);
  const [newKeyTtl, setNewKeyTtl] = useState<number>(90);
  const [createdKeySecret, setCreatedKeySecret] = useState<CreatedApiKeyResponse | null>(null);
  const [copiedSecret, setCopiedSecret] = useState<boolean>(false);
  const [snippetLang, setSnippetLang] = useState<"curl" | "js" | "python">("curl");

  const [memberEmail, setMemberEmail] = useState<string>("");
  const [memberRole, setMemberRole] = useState<"ANALYST" | "VIEWER" | "ADMIN">("ANALYST");
  const [memberPassword, setMemberPassword] = useState<string>("");

  const [auditSearch, setAuditSearch] = useState<string>("");

  const loadConsoleData = useCallback(async () => {
    if (!session) {
      setWorkspace(null);
      setAuditLogs([]);
      setFeedbackList([]);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    const headers = { Authorization: `Bearer ${session.access_token}` };
    try {
      const [wsRes, audRes, fbRes] = await Promise.all([
        fetch("/gateway/api/v1/tenants/me", { headers }),
        fetch("/gateway/api/v1/audit-logs?limit=30", { headers }),
        fetch("/gateway/api/v1/feedback?limit=15", { headers }),
      ]);
      if (!wsRes.ok) {
        const err = (await wsRes.json().catch(() => ({}))) as { detail?: string };
        throw new Error(err.detail ?? "Unable to load workspace settings right now.");
      }
      const wsJson = (await wsRes.json()) as TenantWorkspaceSummary;
      setWorkspace(wsJson);

      if (audRes.ok) {
        const audJson = (await audRes.json()) as { items: AuditLogItem[] };
        setAuditLogs(audJson.items ?? []);
      }
      if (fbRes.ok) {
        const fbJson = (await fbRes.json()) as { items: FeedbackRecordResponse[] };
        setFeedbackList(fbJson.items ?? []);
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : "Unable to reach workspace management right now.",
      );
    } finally {
      setLoading(false);
    }
  }, [session]);

  useEffect(() => {
    void loadConsoleData();
  }, [loadConsoleData]);

  useEffect(() => {
    const tier = (workspace?.tenant.plan_tier ?? session?.principal.plan_tier) as
      | "free"
      | "pro"
      | "enterprise"
      | undefined;
    if (tier && PLAN_DEFAULT_RPM[tier]) {
      setNewKeyRpm(PLAN_DEFAULT_RPM[tier]);
    }
  }, [workspace?.tenant.plan_tier, session?.principal.plan_tier]);

  const handlePlanChange = async (planTier: "free" | "pro" | "enterprise") => {
    if (!session) return;
    setStatusMsg(null);
    setErrorMsg(null);
    const resp = await fetch("/gateway/api/v1/tenants/me", {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({ plan_tier: planTier }),
    });
    const body = (await resp.json().catch(() => ({}))) as { detail?: string };
    if (!resp.ok) {
      setErrorMsg(body.detail ?? "Unable to change workspace plan.");
      return;
    }
    setStatusMsg(`Workspace subscription tier updated to ${planTier.toUpperCase()}.`);
    onPlanUpdated?.(planTier, PLAN_DEFAULT_RPM[planTier]);
    setNewKeyRpm(PLAN_DEFAULT_RPM[planTier]);
    await loadConsoleData();
  };

  const handleCreateApiKey = async () => {
    if (!session) return;
    setStatusMsg(null);
    setErrorMsg(null);
    setCreatedKeySecret(null);
    const resp = await fetch("/gateway/api/v1/tenants/api-keys", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({
        scopes: KEY_PROFILES[keyProfile].scopes,
        rate_limit_rpm: newKeyRpm,
        ttl_days: newKeyTtl,
      }),
    });
    const body = (await resp.json().catch(() => ({}))) as Partial<CreatedApiKeyResponse> & {
      detail?: string;
    };
    if (!resp.ok || !body.raw_key) {
      setErrorMsg(body.detail ?? "Only workspace Administrators can issue new API keys.");
      return;
    }
    setCreatedKeySecret(body as CreatedApiKeyResponse);
    setStatusMsg(`Issued new integration key (${String(body.key_prefix)}).`);
    await loadConsoleData();
  };

  const handleRevokeKey = async (keyId: string) => {
    if (!session) return;
    setStatusMsg(null);
    setErrorMsg(null);
    const resp = await fetch(`/gateway/api/v1/tenants/api-keys/${encodeURIComponent(keyId)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${session.access_token}` },
    });
    const body = (await resp.json().catch(() => ({}))) as { detail?: string };
    if (!resp.ok) {
      setErrorMsg(body.detail ?? "Only Administrators can revoke API keys.");
      return;
    }
    setStatusMsg("Integration key revoked immediately.");
    await loadConsoleData();
  };

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session || !memberEmail.trim() || !memberPassword) return;
    setStatusMsg(null);
    setErrorMsg(null);
    const resp = await fetch("/gateway/api/v1/tenants/users", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({
        email: memberEmail.trim(),
        role: memberRole,
        password: memberPassword,
      }),
    });
    const body = (await resp.json().catch(() => ({}))) as { detail?: string };
    if (!resp.ok) {
      setErrorMsg(body.detail ?? "Unable to add team member.");
      return;
    }
    setMemberEmail("");
    setMemberPassword("");
    setStatusMsg(`Added ${memberRole} access cleanly for ${memberEmail.trim()}.`);
    await loadConsoleData();
  };

  const handleUpdateMemberRole = async (
    userId: string,
    email: string,
    nextRole: "ADMIN" | "ANALYST" | "VIEWER",
  ) => {
    if (!session) return;
    setStatusMsg(null);
    setErrorMsg(null);
    const resp = await fetch(`/gateway/api/v1/tenants/users/${encodeURIComponent(userId)}/role`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.access_token}`,
      },
      body: JSON.stringify({ role: nextRole }),
    });
    const body = (await resp.json().catch(() => ({}))) as { detail?: string };
    if (!resp.ok) {
      setErrorMsg(body.detail ?? "Unable to update team member role.");
      return;
    }
    setStatusMsg(`Updated role for ${email} to ${nextRole}.`);
    await loadConsoleData();
  };

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter((entry) => {
      const label = (ACTION_LABELS[entry.action] ?? entry.action).toLowerCase();
      return label.includes(q) || entry.target_resource.toLowerCase().includes(q);
    });
  }, [auditLogs, auditSearch]);

  if (!session) {
    return (
      <section className="luxury-vault-card p-10 text-center">
        <div className="mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-[#062116] text-[#e5c97b] shadow-md">
          <Lock className="h-6 w-6" />
        </div>
        <h2 className="mt-4 text-2xl font-extrabold text-[#062116]">
          Plans, Billing &amp; API Key Vault
        </h2>
        <p className="mx-auto mt-2 max-w-lg text-sm text-slate-600">
          Sign in to compare workspace plans, issue encrypted integration keys, invite team members,
          and inspect your organization&apos;s compliance trail.
        </p>
        <button
          type="button"
          onClick={onOpenAuth}
          className="mt-5 inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-[#062116] to-[#13603e] px-5 py-2.5 text-xs font-bold text-white shadow-md hover:brightness-110"
        >
          <KeyRound className="h-4 w-4 text-[#e5c97b]" />
          <span>Sign In or Create Organization</span>
        </button>
      </section>
    );
  }

  const isAdmin = session.principal.role === "ADMIN";
  const currentPlan = (workspace?.tenant.plan_tier ??
    session.principal.plan_tier ??
    "enterprise") as "free" | "pro" | "enterprise";
  const activeKeysCount = (workspace?.api_keys ?? []).filter((k) => k.active).length;
  const memberCount = (workspace?.members ?? []).length;

  const gatewayOrigin =
    typeof window !== "undefined" ? `${window.location.origin}/gateway` : "http://127.0.0.1:8085";

  const snippetText = createdKeySecret
    ? snippetLang === "curl"
      ? `curl -X POST ${gatewayOrigin}/api/v1/scans/check \\\n  -H "Content-Type: application/json" \\\n  -H "X-API-Key: ${createdKeySecret.raw_key}" \\\n  -d '{"url": "https://example.org/verify"}'`
      : snippetLang === "js"
        ? `const res = await fetch("${gatewayOrigin}/api/v1/scans/check", {\n  method: "POST",\n  headers: {\n    "Content-Type": "application/json",\n    "X-API-Key": "${createdKeySecret.raw_key}"\n  },\n  body: JSON.stringify({ url: "https://example.org/verify" })\n});`
        : `import requests\nresp = requests.post(\n    "${gatewayOrigin}/api/v1/scans/check",\n    headers={"X-API-Key": "${createdKeySecret.raw_key}"},\n    json={"url": "https://example.org/verify"}\n)`
    : "";

  return (
    <div className="space-y-6">
      {/* Executive Header Banner */}
      <section className="emerald-hero p-6 sm:p-8">
        <div className="flex flex-wrap items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="luxury-gold-badge uppercase">{currentPlan} Plan</span>
              <span className="rounded-full border border-emerald-400/30 bg-emerald-400/15 px-3 py-0.5 text-[11px] font-semibold text-emerald-100">
                Private Workspace Boundary Active
              </span>
            </div>
            <h1 className="text-2xl font-extrabold tracking-tight text-white sm:text-3xl">
              {workspace?.tenant.name ??
                session.principal.tenant_name ??
                session.principal.tenant_slug}
            </h1>
            <p className="text-xs text-emerald-100/80 sm:text-sm">
              Signed in as{" "}
              <span className="font-semibold text-white">{session.principal.actor_id}</span> (
              <span className="font-semibold text-[#e5c97b]">{session.principal.role}</span>)
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void loadConsoleData()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/20 bg-white/10 px-4 py-2 text-xs font-semibold text-white hover:bg-white/20"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>Sync Workspace</span>
            </button>
          </div>
        </div>
      </section>

      {/* Clean Corporate Console Sub-Navigation */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-slate-200/80 bg-white p-1.5 shadow-xs">
        {(
          [
            { id: "plans", label: "Plans & Billing", icon: CreditCard },
            {
              id: "keys",
              label: `API Key Vault (${String(activeKeysCount)})`,
              icon: KeyRound,
            },
            {
              id: "team",
              label: `Team Directory (${String(memberCount)})`,
              icon: Users,
            },
            {
              id: "audit",
              label: `Audit & Compliance (${String(auditLogs.length)})`,
              icon: History,
            },
          ] as const
        ).map((item) => {
          const Icon = item.icon;
          const active = subTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setSubTab(item.id)}
              className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-bold transition ${
                active
                  ? "bg-[#062116] text-white shadow-xs"
                  : "text-slate-600 hover:bg-slate-50 hover:text-[#062116]"
              }`}
            >
              <Icon className={`h-3.5 w-3.5 ${active ? "text-[#e5c97b]" : "text-slate-400"}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </div>

      {statusMsg && (
        <div className="rounded-2xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs font-semibold text-emerald-900">
          {statusMsg}
        </div>
      )}

      {errorMsg && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs font-semibold text-rose-900">
          <ShieldAlert className="h-4 w-4 shrink-0 text-rose-600" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* TAB 1: PLANS & BILLING */}
      {subTab === "plans" && (
        <StrategicPlansPanel
          currentPlan={currentPlan}
          isAdmin={isAdmin}
          activeKeysCount={activeKeysCount}
          memberCount={memberCount}
          rateLimitRpm={session.principal.rate_limit_rpm}
          onSelectPlan={(plan) => {
            void handlePlanChange(plan);
          }}
        />
      )}

      {/* TAB 2: API KEY VAULT */}
      {subTab === "keys" && (
        <div className="space-y-6">
          {createdKeySecret && (
            <div className="luxury-vault-card space-y-4 border-[#c9a24d] bg-[#fcf7e6] p-5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-extrabold text-[#5e4308]">
                  New Integration API Key Issued — Save Securely (Shown Once)
                </span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(createdKeySecret.raw_key);
                    setCopiedSecret(true);
                    setTimeout(() => setCopiedSecret(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-[#062116] px-3.5 py-1.5 text-xs font-bold text-[#e5c97b]"
                >
                  {copiedSecret ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedSecret ? "Copied Secret" : "Copy Secret Key"}</span>
                </button>
              </div>
              <div className="break-all rounded-xl border border-[#c9a24d]/40 bg-white px-3.5 py-2.5 font-mono text-xs text-slate-900">
                {createdKeySecret.raw_key}
              </div>

              <div className="rounded-2xl border border-[#c9a24d]/30 bg-white/90 p-3.5">
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-bold text-[#062116]">
                    <Code2 className="h-3.5 w-3.5 text-emerald-700" /> Ready-to-Use Integration
                  </span>
                  <div className="flex gap-1">
                    {(["curl", "js", "python"] as const).map((lang) => (
                      <button
                        key={lang}
                        type="button"
                        onClick={() => setSnippetLang(lang)}
                        className={`rounded-lg px-2.5 py-1 text-[10px] font-bold uppercase ${
                          snippetLang === lang
                            ? "bg-[#062116] text-white"
                            : "bg-slate-100 text-slate-600"
                        }`}
                      >
                        {lang}
                      </button>
                    ))}
                  </div>
                </div>
                <pre className="overflow-x-auto rounded-xl bg-[#062116] p-3 font-mono text-[11px] text-emerald-100">
                  {snippetText}
                </pre>
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            {/* Issue Key Builder */}
            <section className="editorial-card p-6 lg:col-span-5">
              <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                <Plus className="h-4 w-4 text-emerald-700" />
                <span>Create Integration API Key</span>
              </h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Connect the Browser Web Shield, email filters, or internal apps securely.
              </p>

              <div className="mt-4 space-y-4 text-xs">
                <div>
                  <label className="mb-1.5 block font-bold text-slate-700">Access Profile</label>
                  <div className="space-y-2">
                    {(Object.entries(KEY_PROFILES) as Array<[KeyProfile, (typeof KEY_PROFILES)["automation"]]>).map(
                      ([id, prof]) => (
                        <button
                          key={id}
                          type="button"
                          onClick={() => setKeyProfile(id)}
                          className={`w-full rounded-xl border p-3 text-left transition ${
                            keyProfile === id
                              ? "border-emerald-700 bg-emerald-50/70"
                              : "border-slate-200 bg-white hover:bg-slate-50"
                          }`}
                        >
                          <div className="font-bold text-[#062116]">{prof.label}</div>
                          <div className="mt-0.5 text-[11px] text-slate-500">{prof.desc}</div>
                        </button>
                      ),
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="mb-1 block font-bold text-slate-700">
                      Speed Limit (checks/min)
                    </label>
                    <select
                      value={newKeyRpm}
                      onChange={(e) => setNewKeyRpm(Number(e.target.value))}
                      className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 font-semibold text-slate-900"
                    >
                      <option value={60}>60 / min (Pilot)</option>
                      <option value={300}>300 / min (Team)</option>
                      <option value={600}>600 / min (Business)</option>
                      <option value={2500}>2,500 / min (High Volume)</option>
                      <option value={5000}>5,000 / min (Enterprise)</option>
                    </select>
                  </div>
                  <div>
                    <label className="mb-1 block font-bold text-slate-700">Key Expiration</label>
                    <select
                      value={newKeyTtl}
                      onChange={(e) => setNewKeyTtl(Number(e.target.value))}
                      className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 font-semibold text-slate-900"
                    >
                      <option value={30}>30 days</option>
                      <option value={90}>90 days (Recommended)</option>
                      <option value={180}>180 days</option>
                      <option value={365}>365 days</option>
                    </select>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={!isAdmin}
                  onClick={() => void handleCreateApiKey()}
                  className="flex w-full items-center justify-center gap-2 rounded-xl bg-[#062116] py-2.5 text-xs font-bold text-[#e5c97b] shadow-sm hover:brightness-110 disabled:opacity-50"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>{isAdmin ? "Generate New API Key" : "Admin Required to Issue Keys"}</span>
                </button>
              </div>
            </section>

            {/* Issued Key Vault Table */}
            <section className="luxury-vault-card p-6 lg:col-span-7">
              <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                <KeyRound className="h-4 w-4 text-[#9a7322]" />
                <span>Issued Integration Keys</span>
              </h2>
              <p className="text-xs text-slate-500">
                Only non-secret key prefixes are retained. Revoke compromised keys instantaneously.
              </p>

              <div className="mt-4 space-y-3">
                {(workspace?.api_keys ?? []).length === 0 ? (
                  <div className="rounded-2xl border border-dashed border-slate-200 p-8 text-center text-xs text-slate-500">
                    No integration keys issued yet. Create one using the panel on the left.
                  </div>
                ) : (
                  workspace?.api_keys.map((key) => (
                    <div
                      key={key.id}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 text-xs"
                    >
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-bold text-[#062116]">
                            {key.key_prefix}••••••••
                          </span>
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                              key.active
                                ? "bg-emerald-100 text-emerald-800"
                                : "bg-slate-200 text-slate-600"
                            }`}
                          >
                            {key.active ? "Active" : "Revoked"}
                          </span>
                          <span className="font-mono text-[11px] font-semibold text-slate-600">
                            {key.rate_limit_rpm.toLocaleString()} checks/min
                          </span>
                          {key.expires_at && (
                            <span className="text-[11px] text-slate-400">
                              Expires {new Date(key.expires_at).toLocaleDateString()}
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {key.scopes.map((sc) => (
                            <span
                              key={sc}
                              className="rounded-md bg-slate-100 px-2 py-0.5 text-[10px] font-semibold text-slate-700"
                            >
                              {SCOPE_LABELS[sc] ?? sc}
                            </span>
                          ))}
                        </div>
                      </div>
                      {key.active && isAdmin && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeKey(key.id)}
                          className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-3 py-1.5 text-[11px] font-bold text-rose-700 hover:bg-rose-100"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          <span>Revoke</span>
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>
        </div>
      )}

      {/* TAB 3: TEAM DIRECTORY */}
      {subTab === "team" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <section className="editorial-card p-6 lg:col-span-5">
            <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
              <UserPlus className="h-4 w-4 text-emerald-700" />
              <span>Provision Team Member</span>
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Grant least-privilege roles to team operators and security auditors.
            </p>

            <form onSubmit={handleAddMember} className="mt-4 space-y-3 text-xs">
              <div>
                <label className="mb-1 block font-bold text-slate-700">Work Email Address</label>
                <input
                  type="email"
                  required
                  value={memberEmail}
                  onChange={(e) => setMemberEmail(e.target.value)}
                  placeholder="colleague@company.com"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 outline-none focus:border-emerald-700"
                />
              </div>
              <div>
                <label className="mb-1 block font-bold text-slate-700">Workspace Role</label>
                <select
                  value={memberRole}
                  onChange={(e) => setMemberRole(e.target.value as "ANALYST" | "VIEWER" | "ADMIN")}
                  className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 font-semibold"
                >
                  <option value="ANALYST">Analyst — Inspect links, rules &amp; threat reviews</option>
                  <option value="VIEWER">Viewer — Read-only reports &amp; dashboard access</option>
                  <option value="ADMIN">Admin — Billing plans, API keys &amp; team management</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block font-bold text-slate-700">
                  Initial Password (min 8 characters)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={memberPassword}
                  onChange={(e) => setMemberPassword(e.target.value)}
                  placeholder="Strong temporary password"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 outline-none focus:border-emerald-700"
                />
              </div>
              <button
                type="submit"
                disabled={!isAdmin}
                className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-emerald-700 py-2.5 text-xs font-bold text-white hover:bg-emerald-800 disabled:opacity-50"
              >
                <UserPlus className="h-3.5 w-3.5" />
                <span>{isAdmin ? "Add Team Member" : "Admin Required to Invite"}</span>
              </button>
            </form>
          </section>

          <section className="editorial-card p-6 lg:col-span-7">
            <h2 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
              <Building2 className="h-4 w-4 text-emerald-700" />
              <span>Workspace Team Directory</span>
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Active accounts permitted inside your isolated organization boundary.
            </p>

            <div className="mt-3 rounded-2xl border border-[#c9a24d]/40 bg-[#faf6eb] px-4 py-2.5 text-xs text-[#4b3608]">
              <strong>Workspace Admin(s):</strong>{" "}
              {(workspace?.members ?? [])
                .filter((m) => m.role === "ADMIN")
                .map((m) => m.email)
                .join(", ") || session.principal.actor_id}
            </div>

            <div className="mt-4 divide-y divide-slate-100 rounded-2xl border border-slate-200/80 bg-white">
              {(workspace?.members ?? []).map((member) => (
                <div
                  key={member.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-emerald-100 font-bold uppercase text-emerald-800">
                      {member.email.slice(0, 2)}
                    </span>
                    <div className="min-w-0">
                      <div className="truncate font-bold text-[#062116]">{member.email}</div>
                      <div className="text-[11px] text-slate-500">
                        {member.oauth_provider
                          ? `Company SSO (${member.oauth_provider})`
                          : "Email & Password"}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {isAdmin ? (
                      <select
                        value={member.role}
                        aria-label={`Role for ${member.email}`}
                        onChange={(e) => {
                          void handleUpdateMemberRole(
                            member.id,
                            member.email,
                            e.target.value as "ADMIN" | "ANALYST" | "VIEWER",
                          );
                        }}
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-bold text-[#062116]"
                      >
                        <option value="ADMIN">ADMIN</option>
                        <option value="ANALYST">ANALYST</option>
                        <option value="VIEWER">VIEWER</option>
                      </select>
                    ) : (
                      <span className="rounded-lg bg-[#062116] px-2.5 py-1 text-[10px] font-bold text-[#e5c97b]">
                        {member.role}
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: AUDIT & COMPLIANCE */}
      {subTab === "audit" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <section className="editorial-card p-6 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="flex items-center gap-2 text-base font-extrabold text-[#062116]">
                  <ShieldCheck className="h-4 w-4 text-emerald-700" />
                  <span>Workspace Security Audit Log</span>
                </h3>
                <p className="text-xs text-slate-500">
                  Tamper-evident record of sign-ins, plan changes, and key lifecycle actions.
                </p>
              </div>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-400" />
                <input
                  type="text"
                  value={auditSearch}
                  onChange={(e) => setAuditSearch(e.target.value)}
                  placeholder="Filter events…"
                  className="rounded-xl border border-slate-200 bg-slate-50 py-1.5 pr-3 pl-8 text-xs outline-none focus:border-emerald-700 focus:bg-white"
                />
              </div>
            </div>

            <div className="mt-4 overflow-x-auto rounded-2xl border border-slate-200/80">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="bg-slate-50 text-[10px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-2.5 font-bold">Event</th>
                    <th className="px-4 py-2.5 font-bold">Scope</th>
                    <th className="px-4 py-2.5 text-right font-bold">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 bg-white">
                  {filteredAudit.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-6 text-center text-slate-500">
                        No matching audit events recorded.
                      </td>
                    </tr>
                  ) : (
                    filteredAudit.map((entry) => (
                      <tr key={entry.id} className="hover:bg-slate-50/70">
                        <td className="px-4 py-2.5">
                          <span className="rounded-md bg-emerald-50 px-2 py-0.5 font-bold text-emerald-900">
                            {ACTION_LABELS[entry.action] ?? entry.action}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-slate-600">
                          {friendlyTarget(entry.target_resource)}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono text-[11px] text-slate-400">
                          {new Date(entry.created_at).toLocaleTimeString()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="editorial-card p-6 lg:col-span-5">
            <h3 className="text-base font-extrabold text-[#062116]">Confirmed Analyst Reviews</h3>
            <p className="text-xs text-slate-500">
              Human verification verdicts queued to sharpen future phishing protection.
            </p>
            <div className="mt-4 max-h-80 space-y-2.5 overflow-y-auto">
              {feedbackList.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-slate-200 p-6 text-center text-xs text-slate-500">
                  Use the Mark Safe / Confirm Phishing buttons in URL Scanner to record analyst
                  verdicts.
                </div>
              ) : (
                feedbackList.map((fb) => (
                  <div
                    key={fb.feedback_id}
                    className="rounded-2xl border border-slate-200/80 bg-white p-3.5 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                          fb.true_label === "BENIGN"
                            ? "bg-emerald-100 text-emerald-800"
                            : "bg-rose-100 text-rose-800"
                        }`}
                      >
                        {fb.true_label === "BENIGN"
                          ? "Confirmed Safe"
                          : fb.true_label === "PHISHING"
                            ? "Confirmed Phishing"
                            : "Confirmed Malware"}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {new Date(fb.occurred_at).toLocaleTimeString()}
                      </span>
                    </div>
                    {fb.notes && <p className="mt-1.5 text-[11px] text-slate-600">{fb.notes}</p>}
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
