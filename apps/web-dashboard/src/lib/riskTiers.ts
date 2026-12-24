export interface RiskTierMeta {
  code:
    | "UNVERIFIED"
    | "LOW_RISK"
    | "MODERATE_RISK"
    | "SUSPICIOUS"
    | "HIGH_RISK"
    | "CRITICAL_RISK";
  label: string;
  accentStroke: string;
  pillClass: string;
}

export interface RiskTierOptions {
  unifiedVerdict?: string | null;
}

/**
 * Single authoritative 0-100 risk tier mapping shared across the top Threat Risk Index card,
 * PrecisionRadialDial, Live Deep Verification card, and backend API responses.
 */
export function getRiskTierMeta(score100: number, options?: RiskTierOptions): RiskTierMeta {
  const s = Math.max(0, Math.min(100, Math.round(Number.isFinite(score100) ? score100 : 0)));
  if (options?.unifiedVerdict === "VERIFICATION_INCOMPLETE" && s <= 39) {
    return {
      code: "UNVERIFIED",
      label: "Incomplete",
      accentStroke: "#64748b",
      pillClass: "bg-slate-100 text-slate-800 border border-slate-300",
    };
  }
  if (s <= 19) {
    return {
      code: "LOW_RISK",
      label: "Low Risk",
      accentStroke: "#059669",
      pillClass: "bg-emerald-50 text-emerald-900 border border-emerald-200",
    };
  }
  if (s <= 39) {
    return {
      code: "MODERATE_RISK",
      label: "Moderate Risk",
      accentStroke: "#d97706",
      pillClass: "bg-amber-50 text-amber-900 border border-amber-200",
    };
  }
  if (s <= 59) {
    return {
      code: "SUSPICIOUS",
      label: "Suspicious",
      accentStroke: "#d97706",
      pillClass: "bg-amber-100 text-amber-950 border border-amber-300",
    };
  }
  if (s <= 79) {
    return {
      code: "HIGH_RISK",
      label: "High Risk",
      accentStroke: "#ea580c",
      pillClass: "bg-orange-100 text-orange-950 border border-orange-300",
    };
  }
  return {
    code: "CRITICAL_RISK",
    label: "Critical Risk",
    accentStroke: "#e11d48",
    pillClass: "bg-rose-100 text-rose-950 border border-rose-300",
  };
}

export interface ConnectionTypeState {
  label: string;
  tone: "safe" | "warn" | "danger" | "neutral";
}

export interface TlsConnectionInput {
  status?: string;
  verified?: boolean;
  protocol?: string;
  error_kind?: string;
  reason?: string;
}

/**
 * Derive user-facing "Connection Type" strictly from live TLS handshake telemetry when available;
 * before Deep Verification runs, explicitly marks scheme-only state as unverified.
 */
export function deriveConnectionType(
  normalizedUrl: string,
  tls: TlsConnectionInput | null | undefined,
): ConnectionTypeState {
  const isHttpsScheme = normalizedUrl.toLowerCase().startsWith("https://");
  if (!tls || !tls.status) {
    return isHttpsScheme
      ? { label: "HTTPS Scheme (Unverified)", tone: "neutral" }
      : { label: "Unencrypted HTTP (Unverified)", tone: "warn" };
  }

  const status = tls.status.toLowerCase();
  if (status === "ok" && tls.verified) {
    return {
      label: tls.protocol ? `Verified HTTPS (${tls.protocol})` : "Verified HTTPS",
      tone: "safe",
    };
  }
  if (status === "ok" && tls.verified === false) {
    return { label: "Invalid / Untrusted HTTPS Cert", tone: "danger" };
  }
  if (status === "failed") {
    const kind = (tls.error_kind ?? "").toLowerCase();
    if (kind === "timeout") {
      return { label: "HTTPS Timed Out (Network / ISP Block?)", tone: "warn" };
    }
    if (kind === "connection_reset") {
      return { label: "HTTPS Reset (Firewall / ISP Block?)", tone: "warn" };
    }
    if (kind === "network_unreachable") {
      return { label: "HTTPS Unreachable (Network)", tone: "warn" };
    }
    if (kind === "connection_refused" || tls.reason === "no_https") {
      return { label: "No HTTPS Offered (Port 443 Closed)", tone: "danger" };
    }
    return { label: "HTTPS Unreachable / Failed", tone: "danger" };
  }
  if (status === "skipped") {
    return isHttpsScheme
      ? { label: "HTTPS Scheme (Live TLS Not Checked)", tone: "neutral" }
      : { label: "Unencrypted HTTP (TLS Skipped)", tone: "warn" };
  }
  return { label: "HTTPS Status Unknown", tone: "neutral" };
}
