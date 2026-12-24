"use client";

import Link from "next/link";
import type { LucideIcon } from "lucide-react";
import {
  Activity,
  BarChart3,
  Bot,
  Building2,
  Files,
  KeyRound,
  Lock,
  Network,
  Radio,
  ScanSearch,
  ShieldAlert,
} from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";
import type { AuthSessionResponse } from "@/types/workbench";

export type ActiveTab = "scanner" | "live" | "copilot" | "intel" | "governance" | "observatory" | "infra";

interface NavbarProps {
  activeTab: ActiveTab | "batch" | "trust";
  onTabChange?: (tab: ActiveTab) => void;
  protectionOnline: boolean;
  session: AuthSessionResponse | null;
  rateLimitRemaining: number | null;
  onOpenAuth: () => void;
}

const HOME_TABS: Array<{ id: ActiveTab; label: string; icon: LucideIcon }> = [
  { id: "scanner", label: "Scanner", icon: ScanSearch },
  { id: "live", label: "Live Feed", icon: Radio },
  { id: "copilot", label: "AI Copilot", icon: Bot },
  { id: "intel", label: "Threat Hub", icon: Network },
  { id: "governance", label: "Plans & Keys", icon: Building2 },
  { id: "observatory", label: "Analytics", icon: BarChart3 },
  { id: "infra", label: "Health", icon: Activity },
];

function roleLabel(role: string): string {
  if (role === "ADMIN") return "Admin";
  if (role === "ANALYST") return "Analyst";
  return "Viewer";
}

export function Navbar({
  activeTab,
  onTabChange,
  protectionOnline,
  session,
  rateLimitRemaining,
  onOpenAuth,
}: NavbarProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-[#c9a24d]/25 bg-white/92 shadow-[0_6px_28px_-14px_rgba(6,33,22,0.16)] backdrop-blur-xl">
      <div className="mx-auto flex max-w-[1400px] flex-wrap items-center justify-between gap-2 px-4 py-3 sm:px-6 xl:flex-nowrap lg:px-8">
        <Link href="/" className="text-left focus:outline-none">
          <BrandLogo />
        </Link>

        <nav
          aria-label="Primary sections"
          className="flex w-full items-center gap-0.5 overflow-x-auto rounded-2xl border border-[#062116]/10 bg-[#f4f7f4] p-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden xl:w-auto"
        >
          {HOME_TABS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            const className = `flex shrink-0 items-center gap-1 rounded-xl px-2 py-1.5 text-[11px] font-semibold transition-all 2xl:px-2.5 ${
              active
                ? "bg-[#062116] text-white shadow-sm ring-1 ring-[#c9a24d]/35"
                : "text-slate-600 hover:bg-white hover:text-[#062116]"
            }`;
            if (onTabChange) {
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onTabChange(item.id)}
                  className={className}
                >
                  <Icon className={`h-3.5 w-3.5 ${active ? "text-[#e5c97b]" : "text-slate-400"}`} />
                  <span>{item.label}</span>
                </button>
              );
            }
            return (
              <Link key={item.id} href={`/?tab=${item.id}`} className={className}>
                <Icon className={`h-3.5 w-3.5 ${active ? "text-[#e5c97b]" : "text-slate-400"}`} />
                <span>{item.label}</span>
              </Link>
            );
          })}

          <Link
            href="/batch"
            className={`flex shrink-0 items-center gap-1 rounded-xl px-2 py-1.5 text-[11px] font-semibold transition-all 2xl:px-2.5 ${
              activeTab === "batch"
                ? "bg-[#062116] text-white shadow-sm ring-1 ring-[#c9a24d]/35"
                : "text-slate-600 hover:bg-white hover:text-[#062116]"
            }`}
          >
            <Files
              className={`h-3.5 w-3.5 ${activeTab === "batch" ? "text-[#e5c97b]" : "text-slate-400"}`}
            />
            <span>Bulk Audit</span>
          </Link>

          <Link
            href="/trust"
            className={`flex shrink-0 items-center gap-1 rounded-xl px-2 py-1.5 text-[11px] font-semibold transition-all 2xl:px-2.5 ${
              activeTab === "trust"
                ? "bg-[#062116] text-white shadow-sm ring-1 ring-[#c9a24d]/35"
                : "text-slate-600 hover:bg-white hover:text-[#062116]"
            }`}
          >
            <Lock
              className={`h-3.5 w-3.5 ${activeTab === "trust" ? "text-[#e5c97b]" : "text-slate-400"}`}
            />
            <span>Security</span>
          </Link>
        </nav>

        <div className="flex items-center gap-2">
          <div
            className={`hidden items-center gap-1.5 rounded-xl border px-2.5 py-1.5 text-[11px] font-semibold 2xl:flex ${
              protectionOnline
                ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                : "border-amber-200 bg-amber-50 text-amber-800"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                protectionOnline ? "bg-emerald-500" : "bg-amber-400"
              }`}
            />
            <span>{protectionOnline ? "Protection Active" : "Reconnecting Engine"}</span>
          </div>

          <button
            type="button"
            onClick={onOpenAuth}
            className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-semibold transition ${
              session
                ? "border-[#c9a24d]/45 bg-gradient-to-r from-[#f7f9f7] to-[#faf6eb] text-[#062116] hover:border-[#c9a24d]"
                : "border-[#062116] bg-[#062116] text-white hover:bg-[#0d3b26]"
            }`}
          >
            {session ? (
              <KeyRound className="h-3.5 w-3.5 text-[#9a7322]" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-[#e5c97b]" />
            )}
            <span className="max-w-[125px] truncate 2xl:max-w-[180px]">
              {session
                ? `${session.principal.tenant_name ?? session.principal.tenant_slug} · ${roleLabel(session.principal.role)}`
                : "Sign In"}
            </span>
            {session && rateLimitRemaining !== null && (
              <span className="hidden rounded-lg bg-[#062116] px-2 py-0.5 font-mono text-[10px] font-medium text-[#e5c97b] md:inline">
                {String(rateLimitRemaining)}/min
              </span>
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
