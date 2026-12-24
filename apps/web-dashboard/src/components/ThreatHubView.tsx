"use client";

import { useState } from "react";
import {
  FileSearch,
  FolderKanban,
  MailWarning,
  Network,
  QrCode,
  Search,
  ShieldAlert,
  Upload,
} from "lucide-react";
import type { AuthSessionResponse } from "@/types/workbench";

interface ThreatHubViewProps {
  session: AuthSessionResponse | null;
  onOpenAuth: () => void;
}

type HubSection = "graph" | "files" | "channels" | "soc";

export function ThreatHubView({ session, onOpenAuth }: ThreatHubViewProps) {
  const [section, setSection] = useState<HubSection>("graph");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Threat Graph state
  const [domainQuery, setDomainQuery] = useState("paypal-login-check.xyz");
  const [observeDomain, setObserveDomain] = useState("");
  const [observeIp, setObserveIp] = useState("198.51.100.42");
  const [observeAsn, setObserveAsn] = useState("BulletproofHost Ltd");
  const [observeTls, setObserveTls] = useState("cert-fp-01");
  const [graphResult, setGraphResult] = useState<Record<string, unknown> | null>(null);

  // File Intelligence state
  const [fileResult, setFileResult] = useState<Record<string, unknown> | null>(null);

  // Omnichannel state
  const [smsText, setSmsText] = useState(
    "Package held at customs. Pay redelivery fee via https://bit.ly/3fakeFee",
  );
  const [emlText, setEmlText] = useState(
    "From: Billing <security@paypal.com>\nReply-To: support@evil-drop.xyz\nAuthentication-Results: mx.local; spf=fail\nSubject: Verify Account\nContent-Type: text/html\n\n<a href='https://paypa1-auth.xyz/verify'>https://www.paypal.com/verify</a>",
  );
  const [channelResult, setChannelResult] = useState<Record<string, unknown> | null>(null);

  // SOC Hunt & Cases state
  const [huntHost, setHuntHost] = useState("paypa");
  const [huntResult, setHuntResult] = useState<Record<string, unknown> | null>(null);
  const [caseTitle, setCaseTitle] = useState("Investigate credential phishing infrastructure");
  const [caseIndicator, setCaseIndicator] = useState("paypa1-auth.xyz");
  const [casesList, setCasesList] = useState<Array<Record<string, unknown>>>([]);

  const authHeaders = (): Record<string, string> => {
    if (!session?.access_token) return {};
    return { Authorization: `Bearer ${session.access_token}` };
  };

  const requireSignedIn = (): boolean => {
    if (session?.access_token) return true;
    onOpenAuth();
    return false;
  };

  const handleGraphQuery = async () => {
    if (!requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/intel/graph/query", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ domain: domainQuery, max_hops: 2 }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "Graph query failed"));
      setGraphResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Graph query error");
    } finally {
      setBusy(false);
    }
  };

  const handleObserveNode = async () => {
    if (!requireSignedIn() || !observeDomain.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/intel/graph/observe", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({
          domain: observeDomain.trim(),
          verdict: "PHISHING",
          risk_score: 90,
          ip: observeIp.trim() || null,
          asn_org: observeAsn.trim() || null,
          tls_fingerprint: observeTls.trim() || null,
        }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "Observe failed"));
      setDomainQuery(observeDomain.trim());
      setGraphResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Observe error");
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = async (file: File | undefined) => {
    if (!file || !requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const res = await fetch("/api/v1/files/analyze", {
        method: "POST",
        headers: authHeaders(),
        body: form,
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "File analysis failed"));
      setFileResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "File analysis error");
    } finally {
      setBusy(false);
    }
  };

  const handleQrUpload = async (file: File | undefined) => {
    if (!file || !requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const res = await fetch("/api/v1/channels/qr", {
        method: "POST",
        headers: authHeaders(),
        body: form,
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "QR inspection failed"));
      setChannelResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "QR inspection error");
    } finally {
      setBusy(false);
    }
  };

  const handleEmailCheck = async () => {
    if (!requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/channels/email", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ raw_eml: emlText }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "Email scan failed"));
      setChannelResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Email scan error");
    } finally {
      setBusy(false);
    }
  };

  const handleSmsCheck = async () => {
    if (!requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/channels/sms", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ message: smsText }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "SMS scan failed"));
      setChannelResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "SMS scan error");
    } finally {
      setBusy(false);
    }
  };

  const handleHunt = async () => {
    if (!requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/soc/hunt", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({ host_contains: huntHost.trim() || null }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data.detail ?? "Hunt query failed"));
      setHuntResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Hunt query error");
    } finally {
      setBusy(false);
    }
  };

  const handleCreateCase = async () => {
    if (!requireSignedIn()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/v1/soc/cases", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeaders() },
        body: JSON.stringify({
          title: caseTitle,
          severity: "HIGH",
          target_indicator: caseIndicator,
          summary: "Created from Threat Hub SOC Workbench",
        }),
      });
      if (!res.ok) throw new Error("Unable to create SOC case");
      const listRes = await fetch("/api/v1/soc/cases", { headers: authHeaders() });
      const listData = (await listRes.json()) as { cases?: Array<Record<string, unknown>> };
      setCasesList(listData.cases ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Case creation error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="editorial-card border-[#c9a24d]/30 bg-gradient-to-br from-[#062116] via-[#0a2f1f] to-[#062116] p-6 text-white">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-[0.2em] text-[#e5c97b]">
              First-Party Intelligence Operations
            </p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight">
              Threat Graph, File Inspector, Omnichannel &amp; SOC Hunting
            </h1>
            <p className="mt-1 text-sm text-emerald-100/80">
              Independent infrastructure correlation, static malware triage, phishing channel checks,
              and tenant-isolated SOC workflows with zero third-party API dependency.
            </p>
          </div>
          {!session && (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex items-center gap-2 rounded-xl bg-[#c9a24d] px-4 py-2 text-xs font-bold text-[#062116] shadow-sm hover:bg-[#e5c97b]"
            >
              <ShieldAlert className="h-4 w-4" />
              Sign In to Run Operations
            </button>
          )}
        </div>

        <div className="mt-5 flex flex-wrap gap-2">
          {(
            [
              { id: "graph", label: "Threat Graph", icon: Network },
              { id: "files", label: "File & Attachment", icon: FileSearch },
              { id: "channels", label: "Email / SMS / QR", icon: MailWarning },
              { id: "soc", label: "SOC Hunt & Cases", icon: FolderKanban },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setSection(item.id);
                  setError(null);
                }}
                className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold transition ${
                  active
                    ? "bg-white text-[#062116] shadow-sm"
                    : "bg-white/10 text-emerald-100 hover:bg-white/20"
                }`}
              >
                <Icon className="h-4 w-4" />
                {item.label}
              </button>
            );
          })}
        </div>
      </div>

      {error && (
        <div className="editorial-card border-rose-200 bg-rose-50 p-4 text-xs font-medium text-rose-800">
          {error}
        </div>
      )}

      {section === "graph" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="editorial-card space-y-4 p-6">
            <h2 className="text-base font-bold text-[#062116]">Ingest &amp; Correlate Domain Infrastructure</h2>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                value={observeDomain}
                onChange={(e) => setObserveDomain(e.target.value)}
                placeholder="Domain (e.g. paypal-login-check.xyz)"
                className="rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
              <input
                value={observeIp}
                onChange={(e) => setObserveIp(e.target.value)}
                placeholder="Resolved IP"
                className="rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
              <input
                value={observeAsn}
                onChange={(e) => setObserveAsn(e.target.value)}
                placeholder="ASN / Hosting Provider"
                className="rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
              <input
                value={observeTls}
                onChange={(e) => setObserveTls(e.target.value)}
                placeholder="TLS Fingerprint / Serial"
                className="rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleObserveNode}
                className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0d3b26] disabled:opacity-50"
              >
                Record Observation
              </button>
              <input
                value={domainQuery}
                onChange={(e) => setDomainQuery(e.target.value)}
                placeholder="Query connected domains"
                className="flex-1 rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleGraphQuery}
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#062116] px-4 py-2 text-xs font-semibold text-[#062116] hover:bg-emerald-50"
              >
                <Search className="h-3.5 w-3.5" />
                Trace Graph
              </button>
            </div>
          </div>

          <div className="editorial-card p-6">
            <h2 className="text-base font-bold text-[#062116]">Graph Relationships &amp; CDN Suppression</h2>
            <pre className="mt-3 max-h-72 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-emerald-200">
              {graphResult ? JSON.stringify(graphResult, null, 2) : "Query a domain or record an observation to inspect non-CDN infrastructure clusters."}
            </pre>
          </div>
        </div>
      )}

      {section === "files" && (
        <div className="editorial-card space-y-4 p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-bold text-[#062116]">Static PDF / Office / Executable Inspector</h2>
              <p className="text-xs text-slate-600">
                Inspects magic bytes, SHA-256, PDF /OpenAction &amp; /JS tokens, Office remote templates &amp; VBA macros, PE entropy, and embedded phishing URLs safely without execution.
              </p>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0d3b26]">
              <Upload className="h-4 w-4 text-[#e5c97b]" />
              <span>{busy ? "Inspecting..." : "Upload File (<=25MB)"}</span>
              <input
                type="file"
                className="hidden"
                onChange={(e) => handleFileUpload(e.target.files?.[0])}
              />
            </label>
          </div>
          <pre className="max-h-96 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-emerald-200">
            {fileResult ? JSON.stringify(fileResult, null, 2) : "Select a .pdf, .docx, .exe, or script file to run bounded static inspection."}
          </pre>
        </div>
      )}

      {section === "channels" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="editorial-card space-y-4 p-6">
            <h2 className="text-base font-bold text-[#062116]">Email (.eml), SMS &amp; QR Phishing Analyzer</h2>
            <textarea
              rows={4}
              value={emlText}
              onChange={(e) => setEmlText(e.target.value)}
              className="w-full rounded-xl border border-slate-200 p-3 font-mono text-xs"
            />
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={handleEmailCheck}
                className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white"
              >
                Inspect Raw Email
              </button>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-[#062116] px-4 py-2 text-xs font-semibold text-[#062116]">
                <QrCode className="h-3.5 w-3.5" />
                Decode QR Image
                <input
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => handleQrUpload(e.target.files?.[0])}
                />
              </label>
            </div>
            <div className="flex gap-2">
              <input
                value={smsText}
                onChange={(e) => setSmsText(e.target.value)}
                className="flex-1 rounded-xl border border-slate-200 px-3 py-2 text-xs"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleSmsCheck}
                className="rounded-xl bg-amber-600 px-4 py-2 text-xs font-semibold text-white"
              >
                Scan SMS
              </button>
            </div>
          </div>

          <div className="editorial-card p-6">
            <h2 className="text-base font-bold text-[#062116]">PII-Redacted Channel Analysis</h2>
            <pre className="mt-3 max-h-80 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-emerald-200">
              {channelResult ? JSON.stringify(channelResult, null, 2) : "Run an Email, SMS, or QR check to inspect SPF/DKIM mismatches, spoofed anchors, and extracted URL verdicts."}
            </pre>
          </div>
        </div>
      )}

      {section === "soc" && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="editorial-card space-y-4 p-6">
            <h2 className="text-base font-bold text-[#062116]">Parameterized Threat Hunting</h2>
            <div className="flex gap-2">
              <input
                value={huntHost}
                onChange={(e) => setHuntHost(e.target.value)}
                placeholder="Host substring filter (SQLi-safe)"
                className="flex-1 rounded-xl border border-slate-200 px-3 py-2 text-sm"
              />
              <button
                type="button"
                disabled={busy}
                onClick={handleHunt}
                className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white"
              >
                Execute Hunt
              </button>
            </div>
            <pre className="max-h-60 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-emerald-200">
              {huntResult ? JSON.stringify(huntResult, null, 2) : "Execute a tenant-scoped hunt to compile parameterized SQL and search matching indicators."}
            </pre>
          </div>

          <div className="editorial-card space-y-4 p-6">
            <h2 className="text-base font-bold text-[#062116]">SOC Incident Cases (SLA Tracked)</h2>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                value={caseTitle}
                onChange={(e) => setCaseTitle(e.target.value)}
                placeholder="Incident title"
                className="rounded-xl border border-slate-200 px-3 py-2 text-xs"
              />
              <input
                value={caseIndicator}
                onChange={(e) => setCaseIndicator(e.target.value)}
                placeholder="Target domain / SHA-256"
                className="rounded-xl border border-slate-200 px-3 py-2 text-xs"
              />
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={handleCreateCase}
              className="rounded-xl bg-[#062116] px-4 py-2 text-xs font-semibold text-white"
            >
              Open Incident Case
            </button>
            <pre className="max-h-56 overflow-auto rounded-xl bg-slate-950 p-4 text-xs text-emerald-200">
              {casesList.length > 0 ? JSON.stringify(casesList, null, 2) : "No SOC cases created yet in this session."}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
}
