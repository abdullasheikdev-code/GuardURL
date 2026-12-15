"""Curated MITRE ATT&CK and phishing-response knowledge base for GuardURL Security Copilot."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ThreatIntelDoc:
    doc_id: str
    technique_id: str
    title: str
    plain_summary: str
    keywords: tuple[str, ...]
    recommended_steps: tuple[str, ...]


THREAT_INTEL_DOCS: tuple[ThreatIntelDoc, ...] = (
    ThreatIntelDoc(
        doc_id="mitre-t1566-002",
        technique_id="MITRE T1566.002",
        title="Spearphishing Link & Credential Harvesting",
        plain_summary=(
            "Attackers send deceptive links disguised as urgent account alerts, payroll updates, "
            "or invoice verifications to trick employees into typing work passwords or MFA codes."
        ),
        keywords=(
            "login",
            "verify",
            "account",
            "password",
            "signin",
            "wallet",
            "update",
            "phishing",
            "credential",
            "paypal",
            "microsoft",
            "invoice",
        ),
        recommended_steps=(
            "Do not open the link or type credentials on the destination page.",
            "Navigate manually to the vendor's official bookmark or verified homepage instead.",
            "If anyone clicked or entered a password, reset the account password and revoke active sessions immediately.",
        ),
    ),
    ThreatIntelDoc(
        doc_id="mitre-t1036-005",
        technique_id="MITRE T1036.005",
        title="Brand Impersonation & Lookalike Domains",
        plain_summary=(
            "Attackers register domains that swap characters (such as 'paypa1' or international Unicode "
            "homoglyphs) or tuck a trusted brand name into a subdomain while hosting on an unrelated root domain."
        ),
        keywords=(
            "brand",
            "lookalike",
            "punycode",
            "subdomain",
            "impersonation",
            "spoof",
            "homoglyph",
            "domain",
            "typosquat",
        ),
        recommended_steps=(
            "Always read the core registered domain right before the first single slash, ignoring subdomains.",
            "Block the offending domain across your organization workspace policy.",
            "Verify visual branding only when visiting your known official corporate address.",
        ),
    ),
    ThreatIntelDoc(
        doc_id="mitre-t1583-001",
        technique_id="MITRE T1583.001",
        title="Newly Registered Infrastructure & Throwaway TLDs",
        plain_summary=(
            "Phishing campaigns frequently spin up domains registered days or hours before an attack, "
            "often paired with low-cost or unverified registry extensions and short-lived certificates."
        ),
        keywords=(
            "whois",
            "new",
            "recent",
            "registration",
            "age",
            "certificate",
            "tls",
            "xyz",
            "top",
            "tld",
            "age_days",
        ),
        recommended_steps=(
            "Run Deep Analysis to inspect the domain's creation date and TLS certificate issuer.",
            "Treat domains under 30 days old requesting login or payment details as high risk.",
        ),
    ),
    ThreatIntelDoc(
        doc_id="mitre-t1090",
        technique_id="MITRE T1090",
        title="Redirect Chains, Link Shorteners & Obfuscated URLs",
        plain_summary=(
            "Suspicious links often hide the final destination behind shortened URLs, percent-encoded "
            "characters, unusual network ports (:8443), or embedded '@' symbols that deceive quick human inspection."
        ),
        keywords=(
            "shortener",
            "redirect",
            "port",
            "hex",
            "encoded",
            "obfuscated",
            "at_symbol",
            "ip",
            "8443",
        ),
        recommended_steps=(
            "Avoid following links containing numeric IP addresses, non-standard ports, or '@' symbols.",
            "Use GuardURL's scanner to resolve link risk without rendering remote scripts on your device.",
        ),
    ),
    ThreatIntelDoc(
        doc_id="mitre-t1539",
        technique_id="MITRE T1539",
        title="Session Hijacking & OAuth Consent Phishing",
        plain_summary=(
            "Modern phishing pages proxy real login portals in real time to capture session cookies "
            "or malicious OAuth app permissions even when MFA is enabled."
        ),
        keywords=(
            "session",
            "token",
            "oauth",
            "cookie",
            "mfa",
            "sso",
            "consent",
            "auth",
        ),
        recommended_steps=(
            "Check active connected OAuth applications if a user signed in through a flagged link.",
            "Revoke refresh tokens and enforce phishing-resistant MFA (passkeys / hardware keys).",
        ),
    ),
    ThreatIntelDoc(
        doc_id="playbook-safe-share",
        technique_id="GUARDURL PLAYBOOK-01",
        title="Handling Safe vs. Uncertain Links for Employees",
        plain_summary=(
            "Not every flagged link is outright malware; marketing trackers and unusual redirects can "
            "trigger a Caution state while still warranting verification before sharing sensitive data."
        ),
        keywords=(
            "safe",
            "benign",
            "caution",
            "suspicious",
            "employee",
            "team",
            "email",
            "alert",
            "policy",
        ),
        recommended_steps=(
            "Confirm trusted internal SaaS tools only via Workspace & Keys -> Trusted Domain Rules.",
            "Submit analyst feedback ('Mark Safe' or 'Confirm Phishing') to teach future model retraining.",
        ),
    ),
)
