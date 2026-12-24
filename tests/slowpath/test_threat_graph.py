"""Phase 5 unit & security tests: Global Threat Intelligence Graph & anti-CDN false attribution."""

from __future__ import annotations

from pathlib import Path

from conftest import ROOT

from aw.threat_graph import ThreatIntelGraph  # type: ignore  # noqa: E402


def test_graph_correlates_shared_tls_and_dedicated_ip_into_campaign() -> None:
    g = ThreatIntelGraph()
    g.ingest_observation(
        tenant_id=None,
        domain="paypal-login-check.xyz",
        verdict="PHISHING",
        risk_score=94,
        enrichment_data={
            "dns": {"addresses": ["198.51.100.42"], "asn_org": "BulletproofHost Ltd"},
            "tls": {"fingerprint_sha256": "deadbeefcafebabe1234"},
        },
        matched_brand="PayPal",
        visual_dhash="0f0f0f0f0f0f0f0f",
    )
    g.ingest_observation(
        tenant_id=None,
        domain="paypa1-resolution.top",
        verdict="PHISHING",
        risk_score=91,
        enrichment_data={
            "dns": {"addresses": ["198.51.100.42"], "asn_org": "BulletproofHost Ltd"},
            "tls": {"fingerprint_sha256": "deadbeefcafebabe1234"},
        },
        matched_brand="PayPal",
        visual_dhash="0f0f0f0f0f0f0f0f",
    )
    rel = g.related_domains("paypal-login-check.xyz", tenant_id="t-1")
    assert rel["found"] is True
    assert [d["domain"] for d in rel["related_domains"]] == ["paypa1-resolution.top"]
    campaigns = g.detect_campaigns(tenant_id="t-1")
    assert len(campaigns) == 1
    assert campaigns[0]["domain_count"] == 2
    assert "IP:198.51.100.42" in campaigns[0]["shared_indicators"]
    assert "TLS_CERT:deadbeefcafebabe1234" in campaigns[0]["shared_indicators"]


def test_graph_never_blames_innocent_domain_cohosted_on_shared_cdn() -> None:
    g = ThreatIntelGraph()
    g.ingest_observation(
        tenant_id=None,
        domain="innocent-bakery.example",
        verdict="BENIGN",
        risk_score=4,
        enrichment_data={"dns": {"addresses": ["104.16.10.20"], "asn_org": "Cloudflare, Inc."}},
    )
    g.ingest_observation(
        tenant_id=None,
        domain="bad-phish-portal.xyz",
        verdict="PHISHING",
        risk_score=92,
        enrichment_data={"dns": {"addresses": ["104.16.10.20"], "asn_org": "Cloudflare, Inc."}},
    )
    rel = g.related_domains("innocent-bakery.example", tenant_id="t-1")
    assert rel["related_domains"] == []
    assert rel["suppressed_cdn_links"] >= 1
    assert g.detect_campaigns(tenant_id="t-1") == []


def test_graph_enforces_strict_tenant_isolation_for_private_observations() -> None:
    g = ThreatIntelGraph()
    g.ingest_observation(
        tenant_id="tenant-a",
        domain="internal-case-a.example",
        verdict="SUSPICIOUS",
        risk_score=65,
        enrichment_data={"dns": {"addresses": ["198.51.100.88"], "asn_org": "PrivateISP"}},
    )
    g.ingest_observation(
        tenant_id="tenant-a",
        domain="internal-case-a2.example",
        verdict="PHISHING",
        risk_score=89,
        enrichment_data={"dns": {"addresses": ["198.51.100.88"], "asn_org": "PrivateISP"}},
    )
    # Tenant A sees its correlated domains
    assert len(g.related_domains("internal-case-a.example", tenant_id="tenant-a")["related_domains"]) == 1
    # Tenant B must NEVER see Tenant A's private scan observations
    assert g.related_domains("internal-case-a.example", tenant_id="tenant-b")["found"] is False
    assert g.detect_campaigns(tenant_id="tenant-b") == []


def test_migration_002_threat_graph_sql_enforces_rls_and_app_role() -> None:
    sql_path = Path(ROOT) / "infra" / "docker" / "migrations" / "002_threat_graph.sql"
    sql = sql_path.read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS intel_nodes" in sql
    assert "CREATE TABLE IF NOT EXISTS intel_edges" in sql
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "app.tenant_id" in sql
    assert "TO guardurl_app" in sql
