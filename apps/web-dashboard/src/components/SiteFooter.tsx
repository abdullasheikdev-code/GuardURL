"use client";

import { useState } from "react";
import Link from "next/link";
import { ShieldCheck, X } from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";

type LegalDocKey = "privacy" | "terms" | "security" | "license";

const LEGAL_DOCS: Record<LegalDocKey, { title: string; summary: string; points: string[] }> = {
  privacy: {
    title: "GuardURL Privacy & Link Handling Notice",
    summary:
      "GuardURL inspects submitted URLs strictly to protect your organization against phishing and malicious destinations.",
    points: [
      "Embedded usernames, passwords, and sensitive token parameters inside checked URLs are masked before logging.",
      "Every workspace's scan activity, trusted rules, and team accounts remain isolated strictly within your organization boundary.",
      "AI Security Copilot acts in advisory-only mode and never alters your policies or mixes data across organizations.",
    ],
  },
  terms: {
    title: "Enterprise Service Terms Summary",
    summary:
      "Subscription plans define your organization's per-minute check quota, team capacity, and enterprise SSO access.",
    points: [
      "Starter Shield ($0/mo): 60 checks/min and up to 3 seats for pilot evaluation.",
      "Business Protection ($149/mo): 600 checks/min, bulk audits, deep domain checks, and AI Copilot.",
      "Enterprise Command ($799/mo): 5,000 checks/min, unlimited team seats, SSO, and continuous stability monitoring.",
    ],
  },
  security: {
    title: "Vulnerability Disclosure & Defense Standards",
    summary:
      "Security researchers and enterprise administrators can verify live defense shields or report issues cleanly.",
    points: [
      "Every deep link inspection blocks private office networks, localhost, and cloud metadata endpoints automatically.",
      "Workspace API keys are generated once, stored solely as irreversible cryptographic digests, and revocable instantaneously.",
      "Report security findings responsibly via security@guardurl.local (see repository SECURITY.md).",
    ],
  },
  license: {
    title: "Software Copyright & MIT License",
    summary:
      "© 2026 GuardURL Security Platform. Core platform source code is licensed under the MIT License.",
    points: [
      "Permission is granted under the MIT License terms published in the project root LICENSE file.",
      "Third-party datasets and trademarked brand references belong to their respective owners and are used strictly for phishing defense.",
    ],
  },
};

export function SiteFooter() {
  const [openDoc, setOpenDoc] = useState<LegalDocKey | null>(null);

  return (
    <>
      <footer className="mt-12 border-t border-[#c9a24d]/25 bg-white/95 pt-10 pb-6 backdrop-blur-md">
        <div className="mx-auto max-w-[1400px] px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 gap-8 border-b border-slate-200/80 pb-8 md:grid-cols-12">
            {/* Corporate Brand Column */}
            <div className="space-y-3 md:col-span-5">
              <BrandLogo />
              <p className="max-w-md text-xs leading-relaxed text-slate-600">
                Real-time phishing and malicious link defense engineered for corporate teams,
                security operations, and browser-level employee protection.
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[10px] font-bold text-emerald-800">
                  <ShieldCheck className="h-3 w-3 text-emerald-600" />
                  Zero-Trust Tenant Isolation
                </span>
                <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 text-[10px] font-bold text-slate-700">
                  Pre-Click Protection
                </span>
              </div>
            </div>

            {/* Platform Column */}
            <div className="space-y-2.5 md:col-span-2">
              <div className="text-[11px] font-extrabold uppercase tracking-wider text-[#062116]">
                Platform
              </div>
              <ul className="space-y-2 text-xs font-medium text-slate-600">
                <li>
                  <Link href="/?tab=scanner" className="hover:text-[#062116]">
                    URL Scanner
                  </Link>
                </li>
                <li>
                  <Link href="/batch" className="hover:text-[#062116]">
                    Bulk Link Audit
                  </Link>
                </li>
                <li>
                  <Link href="/?tab=live" className="hover:text-[#062116]">
                    Live Threat Feed
                  </Link>
                </li>
                <li>
                  <Link href="/?tab=copilot" className="hover:text-[#062116]">
                    AI Security Copilot
                  </Link>
                </li>
              </ul>
            </div>

            {/* Governance Column */}
            <div className="space-y-2.5 md:col-span-3">
              <div className="text-[11px] font-extrabold uppercase tracking-wider text-[#062116]">
                Governance &amp; Trust
              </div>
              <ul className="space-y-2 text-xs font-medium text-slate-600">
                <li>
                  <Link href="/?tab=governance" className="hover:text-[#062116]">
                    Plans &amp; API Key Vault
                  </Link>
                </li>
                <li>
                  <Link href="/?tab=observatory" className="hover:text-[#062116]">
                    Detection Analytics
                  </Link>
                </li>
                <li>
                  <Link href="/trust" className="hover:text-[#062116]">
                    Security &amp; Trust Center
                  </Link>
                </li>
                <li>
                  <Link href="/?tab=infra" className="hover:text-[#062116]">
                    System Health
                  </Link>
                </li>
              </ul>
            </div>

            {/* Legal & Copyright Column */}
            <div className="space-y-2.5 md:col-span-2">
              <div className="text-[11px] font-extrabold uppercase tracking-wider text-[#062116]">
                Legal &amp; Compliance
              </div>
              <ul className="space-y-2 text-xs font-medium text-slate-600">
                {(
                  [
                    ["privacy", "Privacy Notice"],
                    ["terms", "Service Terms"],
                    ["security", "Security Policy"],
                    ["license", "MIT License"],
                  ] as const
                ).map(([key, label]) => (
                  <li key={key}>
                    <button
                      type="button"
                      onClick={() => setOpenDoc(key)}
                      className="text-left hover:text-[#062116] hover:underline"
                    >
                      {label}
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Bottom Copyright Notice Bar */}
          <div className="flex flex-col gap-2 pt-5 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between">
            <div>
              © {String(new Date().getFullYear())} <strong>GuardURL Security Platform</strong>. All
              rights reserved.
            </div>
            <div className="flex flex-wrap items-center gap-3 text-[11px] font-semibold text-slate-600">
              <span>v1.0 Enterprise Release</span>
              <span aria-hidden="true">·</span>
              <span>Security Contact: security@guardurl.local</span>
            </div>
          </div>
        </div>
      </footer>

      {openDoc && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#041910]/60 p-4 backdrop-blur-xs">
          <div className="w-full max-w-lg rounded-3xl border border-[#c9a24d]/40 bg-white p-6 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <span className="luxury-gold-badge">Legal &amp; Governance</span>
                <h3 className="mt-2 text-lg font-extrabold text-[#062116]">
                  {LEGAL_DOCS[openDoc].title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setOpenDoc(null)}
                className="rounded-xl p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                aria-label="Close legal notice"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600">
              {LEGAL_DOCS[openDoc].summary}
            </p>
            <ul className="mt-4 space-y-2 text-xs text-slate-700">
              {LEGAL_DOCS[openDoc].points.map((pt) => (
                <li
                  key={pt}
                  className="flex items-start gap-2 rounded-xl border border-slate-100 bg-slate-50 p-3"
                >
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
                  <span>{pt}</span>
                </li>
              ))}
            </ul>
            <button
              type="button"
              onClick={() => setOpenDoc(null)}
              className="mt-5 w-full rounded-xl bg-[#062116] py-2.5 text-xs font-bold text-white hover:bg-[#0d3b26]"
            >
              Close
            </button>
          </div>
        </div>
      )}
    </>
  );
}
