import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { deriveConnectionType, getRiskTierMeta } from "./riskTiers";

describe("GuardURL shared UI risk tiers and TLS connection state", () => {
  it("maps score 10/100 consistently to LOW_RISK / Low Risk", () => {
    const tier = getRiskTierMeta(10);
    assert.equal(tier.code, "LOW_RISK");
    assert.equal(tier.label, "Low Risk");

    assert.equal(getRiskTierMeta(25).code, "MODERATE_RISK");
    assert.equal(getRiskTierMeta(45).code, "SUSPICIOUS");
    assert.equal(getRiskTierMeta(68).code, "HIGH_RISK");
    assert.equal(getRiskTierMeta(92).code, "CRITICAL_RISK");
  });

  it("overrides green LOW RISK gauge with slate UNVERIFIED when verification is incomplete", () => {
    const tier = getRiskTierMeta(13, { unifiedVerdict: "VERIFICATION_INCOMPLETE" });
    assert.equal(tier.code, "UNVERIFIED");
    assert.equal(tier.label, "Incomplete");
    assert.notEqual(tier.accentStroke, "#059669");
    assert.equal(tier.accentStroke, "#64748b");

    // Confirmed SAFE_TO_VISIT still renders green Low Risk
    const safeTier = getRiskTierMeta(13, { unifiedVerdict: "SAFE_TO_VISIT" });
    assert.equal(safeTier.code, "LOW_RISK");
    assert.equal(safeTier.accentStroke, "#059669");
  });

  it("overrides Encrypted HTTPS when live TLS fails, times out, or resets", () => {
    // Before deep scan completes, scheme alone MUST show unverified
    assert.equal(
      deriveConnectionType("https://beeg.porn/tag", null).label,
      "HTTPS Scheme (Unverified)",
    );

    // Timeout / ISP reset must override Encrypted HTTPS cleanly
    assert.equal(
      deriveConnectionType("https://beeg.porn/tag", {
        status: "failed",
        error_kind: "timeout",
        reason: "tls_timeout",
      }).label,
      "HTTPS Timed Out (Network / ISP Block?)",
    );
    assert.equal(
      deriveConnectionType("https://beeg.porn/tag", {
        status: "failed",
        error_kind: "connection_reset",
        reason: "connection_reset",
      }).label,
      "HTTPS Reset (Firewall / ISP Block?)",
    );
    assert.equal(
      deriveConnectionType("https://beeg.porn/tag", {
        status: "failed",
        error_kind: "connection_refused",
        reason: "no_https",
      }).label,
      "No HTTPS Offered (Port 443 Closed)",
    );
    assert.equal(
      deriveConnectionType("https://beeg.porn/tag", {
        status: "ok",
        verified: false,
      }).label,
      "Invalid / Untrusted HTTPS Cert",
    );
    assert.equal(
      deriveConnectionType("https://docs.python.org/", {
        status: "ok",
        verified: true,
        protocol: "TLSv1.3",
      }).label,
      "Verified HTTPS (TLSv1.3)",
    );
  });
});
