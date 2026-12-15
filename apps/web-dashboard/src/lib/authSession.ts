import type { AuthSessionResponse } from "@/types/workbench";

const SESSION_KEY = "guardurl.active_session.v1";
const SIGNED_OUT_KEY = "guardurl.signed_out.v1";

export interface AuthProviderMeta {
  id: "google" | "github" | "okta";
  configured: boolean;
  mode: "oauth2_oidc" | "dev_sandbox" | "disabled";
  authorize_url: string;
  redirect_uri: string;
  env_keys: string[];
}

export interface WorkspaceDirectoryMember {
  email: string;
  role: "ADMIN" | "ANALYST" | "VIEWER";
  oauth_provider: string | null;
}

export interface WorkspaceDirectoryInfo {
  slug: string;
  name: string;
  plan_tier: "free" | "pro" | "enterprise";
  admin_emails: string[];
  members: WorkspaceDirectoryMember[];
}

export interface AuthProvidersSummary {
  allow_demo_auth: boolean;
  providers: Record<"google" | "github" | "okta", AuthProviderMeta>;
  workspaces: WorkspaceDirectoryInfo[];
}

export function saveActiveSession(sess: AuthSessionResponse): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(sess));
    window.sessionStorage.removeItem(SIGNED_OUT_KEY);
  } catch {
    // ignore storage quota errors
  }
}

export function clearActiveSession(): void {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage.removeItem(SESSION_KEY);
    window.sessionStorage.setItem(SIGNED_OUT_KEY, "1");
  } catch {
    // ignore
  }
}

export function readStoredSession(): AuthSessionResponse | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AuthSessionResponse;
    if (!parsed?.access_token || !parsed?.principal?.tenant_id) return null;
    if (parsed.expires_at_epoch && parsed.expires_at_epoch * 1000 <= Date.now() + 5000) {
      window.sessionStorage.removeItem(SESSION_KEY);
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function stripQueryParams(keys: string[]): void {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  let changed = false;
  for (const k of keys) {
    if (url.searchParams.has(k)) {
      url.searchParams.delete(k);
      changed = true;
    }
  }
  if (changed) {
    const next = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState({}, "", next);
  }
}

export async function bootstrapOrRestoreSession(): Promise<{
  session: AuthSessionResponse | null;
  ssoError: string | null;
}> {
  if (typeof window !== "undefined") {
    const params = new URLSearchParams(window.location.search);
    const ssoErrorParam = params.get("sso_error");
    const ssoCode = params.get("sso_code");
    if (ssoErrorParam) {
      stripQueryParams(["sso_error", "sso_code"]);
      return {
        session: readStoredSession(),
        ssoError: `Identity provider declined sign-in (${ssoErrorParam}).`,
      };
    }
    if (ssoCode) {
      stripQueryParams(["sso_code"]);
      try {
        const res = await fetch("/gateway/api/v1/auth/oauth2/complete", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code: ssoCode }),
        });
        if (res.ok) {
          const completed = (await res.json()) as AuthSessionResponse;
          saveActiveSession(completed);
          return { session: completed, ssoError: null };
        }
        return {
          session: readStoredSession(),
          ssoError: "Single Sign-On confirmation expired or was already used. Please retry.",
        };
      } catch {
        return {
          session: readStoredSession(),
          ssoError: "Unable to complete Single Sign-On right now.",
        };
      }
    }

    const stored = readStoredSession();
    if (stored) {
      try {
        const check = await fetch("/gateway/api/v1/auth/me", {
          headers: { Authorization: `Bearer ${stored.access_token}` },
        });
        if (check.ok) {
          return { session: stored, ssoError: null };
        }
        if (check.status === 401 || check.status === 403) {
          window.sessionStorage.removeItem(SESSION_KEY);
        } else {
          return { session: stored, ssoError: null };
        }
      } catch {
        return { session: stored, ssoError: null };
      }
    }

    if (window.sessionStorage.getItem(SIGNED_OUT_KEY) === "1") {
      return { session: null, ssoError: null };
    }
  }

  try {
    const provRes = await fetch("/gateway/api/v1/auth/providers").catch(() => null);
    if (provRes && provRes.ok) {
      const prov = (await provRes.json()) as AuthProvidersSummary;
      if (!prov.allow_demo_auth) {
        return { session: null, ssoError: null };
      }
    }

    let res = await fetch("/gateway/api/v1/auth/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ demo_profile: "soc_analyst" }),
    });
    if (res.status >= 500) {
      res = await fetch("/fastpath/v1/auth/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ demo_profile: "soc_analyst" }),
      });
    }
    if (!res.ok) return { session: null, ssoError: null };
    const sess = (await res.json()) as AuthSessionResponse;
    saveActiveSession(sess);
    return { session: sess, ssoError: null };
  } catch {
    return { session: null, ssoError: null };
  }
}
