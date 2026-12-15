import assert from "node:assert/strict";
import crypto from "node:crypto";
import { describe, it, before, after } from "node:test";
import jwt from "jsonwebtoken";
import { io as createClient, type Socket } from "socket.io-client";
import { sanitizeUrlForLog, verifyToken } from "../auth.js";
import { createRealtimeServer, type RealtimeServerHandle } from "../server.js";
import { validateVerdictFinalEvent, type UrlVerdictFinalEvent } from "../verdict.js";

const TEST_SECRET = "test-realtime-secret-32-characters-long";
const TENANT_A = "11111111-1111-4111-8111-111111111111";
const TENANT_B = "22222222-2222-4222-8222-222222222222";

function signToken(tenantId: string, role = "ANALYST"): string {
  return jwt.sign(
    {
      sub: `user-${tenantId.slice(0, 4)}`,
      tenant_id: tenantId,
      tenant_slug: tenantId === TENANT_A ? "tenant-a" : "tenant-b",
      role,
      scopes: ["scan:read", "scan:write"],
    },
    TEST_SECRET,
    { algorithm: "HS256", expiresIn: "1h" },
  );
}

function makeVerdictEvent(tenantId: string, overrides: Partial<UrlVerdictFinalEvent> = {}): UrlVerdictFinalEvent {
  return {
    schema_version: "1.0.0",
    event_id: crypto.randomUUID(),
    tenant_id: tenantId,
    url_hash: "a".repeat(64),
    occurred_at: new Date().toISOString(),
    trace_id: `trace-${crypto.randomUUID().slice(0, 8)}`,
    scan_id: crypto.randomUUID(),
    raw_url: "http://paypa1-login.example.test/verify",
    normalized_host: "paypa1-login.example.test",
    verdict: "PHISHING",
    risk_score: 0.94,
    scan_stage: "FINAL",
    lexical_features: { url_length: 39 },
    enrichment_data: { dns: { status: "ok" } },
    shap_explanation: { top_features: [{ feature: "brand_in_subdomain", contribution: 1.4 }] },
    screenshot_s3_key: null,
    matched_brand: null,
    ...overrides,
  };
}

describe("realtime-service", () => {
  let handle: RealtimeServerHandle;
  let baseUrl: string;

  before(async () => {
    handle = await createRealtimeServer({
      host: "127.0.0.1",
      port: 0,
      jwtSecret: TEST_SECRET,
      corsOrigins: ["*"],
      kafkaEnabled: false,
      kafkaBootstrap: "127.0.0.1:9092",
      kafkaGroupId: "test-group",
      kafkaTopic: "url.verdict.final",
      historyPerTenant: 20,
    });
    baseUrl = `http://127.0.0.1:${String(handle.port())}`;
  });

  after(async () => {
    await handle.close();
  });

  it("validates url.verdict.final schema strictly", () => {
    const valid = makeVerdictEvent(TENANT_A);
    assert.equal(validateVerdictFinalEvent(valid), null);
    assert.notEqual(validateVerdictFinalEvent({ ...valid, extra_field: 1 }), null);
    assert.notEqual(validateVerdictFinalEvent({ ...valid, risk_score: 1.5 }), null);
    assert.notEqual(validateVerdictFinalEvent({ ...valid, scan_stage: "FAST_PATH" }), null);
  });

  it("redacts URL credentials and secret query parameters before logging", () => {
    const clean = sanitizeUrlForLog("https://alice:hunter2@example.com/login?token=abc&ok=1");
    assert.ok(!clean.includes("hunter2"));
    assert.ok(!clean.includes("abc"));
    assert.ok(clean.includes("ok=1"));
  });

  it("rejects unauthenticated requests and forged tenant_id publishes", async () => {
    assert.throws(() => verifyToken(undefined, TEST_SECRET));
    const unauth = await fetch(`${baseUrl}/api/v1/feed`);
    assert.equal(unauth.status, 401);

    const tokenA = signToken(TENANT_A);
    const forged = await fetch(`${baseUrl}/api/v1/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify(makeVerdictEvent(TENANT_B)),
    });
    assert.equal(forged.status, 403);
  });

  it("enforces per-tenant room isolation over Socket.IO and SSE", async () => {
    const tokenA = signToken(TENANT_A);
    const tokenB = signToken(TENANT_B);

    const socketA: Socket = createClient(baseUrl, {
      auth: { token: tokenA },
      transports: ["websocket"],
    });
    const socketB: Socket = createClient(baseUrl, {
      auth: { token: tokenB },
      transports: ["websocket"],
    });

    await Promise.all([
      new Promise<void>((res, rej) => {
        socketA.once("connect", () => res());
        socketA.once("connect_error", rej);
      }),
      new Promise<void>((res, rej) => {
        socketB.once("connect", () => res());
        socketB.once("connect_error", rej);
      }),
    ]);

    const receivedA: UrlVerdictFinalEvent[] = [];
    const receivedB: UrlVerdictFinalEvent[] = [];
    socketA.on("verdict", (ev: UrlVerdictFinalEvent) => receivedA.push(ev));
    socketB.on("verdict", (ev: UrlVerdictFinalEvent) => receivedB.push(ev));

    // Also attach an SSE listener for Tenant A
    const sseController = new AbortController();
    const sseResp = await fetch(`${baseUrl}/api/v1/events?token=${encodeURIComponent(tokenA)}`, {
      signal: sseController.signal,
    });
    assert.equal(sseResp.status, 200);
    const reader = sseResp.body?.getReader();
    assert.ok(reader);

    const evA = makeVerdictEvent(TENANT_A, { normalized_host: "only-tenant-a.example.test" });
    const pubResp = await fetch(`${baseUrl}/api/v1/publish`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${tokenA}` },
      body: JSON.stringify(evA),
    });
    assert.equal(pubResp.status, 202);

    // Wait briefly for Socket.IO delivery
    await new Promise((r) => setTimeout(r, 150));

    // Read SSE chunks until we see the verdict frame
    const decoder = new TextDecoder();
    let sseText = "";
    for (let i = 0; i < 4; i++) {
      const { value, done } = await reader.read();
      if (done) break;
      sseText += decoder.decode(value, { stream: true });
      if (sseText.includes(evA.event_id)) break;
    }

    sseController.abort();
    socketA.disconnect();
    socketB.disconnect();

    assert.equal(receivedA.length, 1);
    assert.equal(receivedA[0]?.event_id, evA.event_id);
    assert.equal(receivedB.length, 0, "Tenant B must NEVER receive Tenant A verdicts");
    assert.ok(sseText.includes(evA.event_id), "Tenant A SSE stream must receive verdict");

    const feedB = await fetch(`${baseUrl}/api/v1/feed`, {
      headers: { Authorization: `Bearer ${tokenB}` },
    });
    const feedBJson = (await feedB.json()) as { events: UrlVerdictFinalEvent[] };
    assert.equal(feedBJson.events.length, 0);
  });

  it("rejects Socket.IO connections without a valid JWT", async () => {
    const badSocket = createClient(baseUrl, {
      auth: { token: "invalid.jwt.token" },
      transports: ["websocket"],
      reconnection: false,
    });
    const err = await new Promise<Error>((resolve) => {
      badSocket.once("connect_error", (e) => resolve(e));
    });
    badSocket.disconnect();
    assert.match(err.message, /Invalid|Unauthorized|expired/i);
  });
});
