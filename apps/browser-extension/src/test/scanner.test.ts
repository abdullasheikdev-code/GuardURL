import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  VerdictCache,
  buildWarningPageUrl,
  classifyApiVerdict,
  scanUrlWithGateway,
  shouldInspectUrl,
} from "../scanner.js";
import { assessDownloadSafety } from "../downloads.js";

describe("browser-extension scanner", () => {
  it("skips browser-internal and loopback URLs, inspects public http(s) URLs", () => {
    assert.equal(shouldInspectUrl("https://docs.python.org/3/"), true);
    assert.equal(shouldInspectUrl("http://paypa1-login.example.com/verify"), true);
    assert.equal(shouldInspectUrl("chrome://extensions"), false);
    assert.equal(shouldInspectUrl("edge://settings"), false);
    assert.equal(shouldInspectUrl("about:blank"), false);
    assert.equal(shouldInspectUrl("http://127.0.0.1:3000/"), false);
    assert.equal(shouldInspectUrl("http://localhost:8085/health"), false);
    assert.equal(shouldInspectUrl("http://10.0.0.5/internal"), false);
    assert.equal(shouldInspectUrl("http://192.168.1.10/router"), false);
    assert.equal(shouldInspectUrl("http://172.16.4.2/grafana"), false);
    assert.equal(shouldInspectUrl("http://169.254.169.254/latest/meta-data/"), false);
    assert.equal(shouldInspectUrl("http://2130706433/secret"), false);
    assert.equal(shouldInspectUrl("http://0x7f000001/secret"), false);
    assert.equal(shouldInspectUrl("http://payroll.corp/login"), false);
    assert.equal(shouldInspectUrl("not a url"), false);
  });

  it("classifies API verdicts into BLOCK, WARN, and ALLOW", () => {
    assert.equal(classifyApiVerdict("BLOCK", 0.96), "BLOCK");
    assert.equal(classifyApiVerdict("PHISHING", 0.88), "BLOCK");
    assert.equal(classifyApiVerdict("UNCERTAIN_SLOW_PATH", 0.52), "WARN");
    assert.equal(classifyApiVerdict("ALLOW", 0.05), "ALLOW");
  });

  it("caches decisions with TTL expiration", () => {
    const cache = new VerdictCache(5_000);
    const decision = {
      url: "https://example.org/",
      host: "example.org",
      verdict: "ALLOW" as const,
      riskScore100: 4,
      summary: "Safe",
      checkedAt: 1000,
    };
    cache.set(decision, 1000);
    assert.deepEqual(cache.get("https://example.org/", 3000), decision);
    assert.equal(cache.get("https://example.org/", 7000), null);
  });

  it("builds a warning interstitial URL and sends X-API-Key to gateway", async () => {
    let seenKey = "";
    const fakeFetch = (async (_input: string | URL | Request, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      seenKey = headers["X-API-Key"] ?? "";
      return new Response(
        JSON.stringify({ verdict: "BLOCK", calibrated_prob: 0.97 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }) as typeof fetch;

    const decision = await scanUrlWithGateway(
      "http://evil-login.example.com/auth",
      { enabled: true, gatewayUrl: "http://127.0.0.1:8085", apiKey: "gurl_live_testkey" },
      fakeFetch,
    );

    assert.equal(seenKey, "gurl_live_testkey");
    assert.equal(decision.verdict, "BLOCK");
    assert.equal(decision.riskScore100, 97);

    const warnUrl = buildWarningPageUrl("chrome-extension://abc/warning.html", decision);
    assert.ok(warnUrl.includes("host=evil-login.example.com"));
    assert.ok(warnUrl.includes("score=97"));
  });

  it("blocks risky executable downloads from flagged or malicious sources", () => {
    const warnDecision = {
      url: "https://untrusted-host.xyz/drop",
      host: "untrusted-host.xyz",
      verdict: "WARN" as const,
      riskScore100: 55,
      summary: "Suspicious",
      checkedAt: Date.now(),
    };
    const exeCheck = assessDownloadSafety("update.exe", "https://untrusted-host.xyz/update.exe", warnDecision);
    assert.equal(exeCheck.riskyExtension, true);
    assert.equal(exeCheck.shouldBlock, true);

    const safePdf = assessDownloadSafety(
      "manual.pdf",
      "https://docs.python.org/manual.pdf",
      { ...warnDecision, verdict: "ALLOW", riskScore100: 3 },
    );
    assert.equal(safePdf.riskyExtension, false);
    assert.equal(safePdf.shouldBlock, false);
  });
});
