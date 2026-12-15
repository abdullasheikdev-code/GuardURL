import jwt from "jsonwebtoken";

export interface VerifiedPrincipal {
  sub: string;
  tenant_id: string;
  tenant_slug: string;
  role: string;
  scopes: string[];
}

export class AuthError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 401) {
    super(message);
    this.name = "AuthError";
    this.statusCode = statusCode;
  }
}

/**
 * Verifies an HS256 JWT issued by GuardURL control-plane / inference-service.
 * tenant_id is ALWAYS extracted from the verified token claims — never from request bodies or params.
 */
export function verifyToken(rawToken: string | undefined, jwtSecret: string): VerifiedPrincipal {
  if (!rawToken || !rawToken.trim()) {
    throw new AuthError("Missing authentication token", 401);
  }
  const token = rawToken.startsWith("Bearer ") ? rawToken.slice(7).trim() : rawToken.trim();
  if (!token) {
    throw new AuthError("Empty authentication token", 401);
  }
  let decoded: jwt.JwtPayload | string;
  try {
    decoded = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
  } catch {
    throw new AuthError("Invalid or expired authentication token", 401);
  }
  if (typeof decoded === "string" || !decoded) {
    throw new AuthError("Malformed token payload", 401);
  }
  const tenantId = typeof decoded.tenant_id === "string" ? decoded.tenant_id.trim() : "";
  if (!tenantId) {
    throw new AuthError("Token missing required tenant_id claim", 401);
  }
  const scopes = Array.isArray(decoded.scopes)
    ? decoded.scopes.filter((s): s is string => typeof s === "string")
    : [];
  return {
    sub: typeof decoded.sub === "string" ? decoded.sub : "unknown",
    tenant_id: tenantId,
    tenant_slug: typeof decoded.tenant_slug === "string" ? decoded.tenant_slug : "workspace",
    role: typeof decoded.role === "string" ? decoded.role : "VIEWER",
    scopes,
  };
}

/**
 * Sanitizes URLs before logging so credentials or sensitive query params are never written to logs.
 */
export function sanitizeUrlForLog(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.username || parsed.password) {
      parsed.username = "REDACTED";
      parsed.password = "";
    }
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (/token|key|secret|pass|auth|session|sig/i.test(key)) {
        parsed.searchParams.set(key, "REDACTED");
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl.replace(/\/\/[^/@\s]+@/g, "//REDACTED@").slice(0, 256);
  }
}

export function logJson(level: "info" | "warn" | "error", msg: string, fields: Record<string, unknown> = {}): void {
  const safeFields: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) {
    if (/token|secret|password|authorization/i.test(k)) continue;
    safeFields[k] = k.includes("url") && typeof v === "string" ? sanitizeUrlForLog(v) : v;
  }
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    service: "realtime-service",
    msg,
    ...safeFields,
  });
  if (level === "error") {
    console.error(line);
  } else {
    console.log(line);
  }
}
