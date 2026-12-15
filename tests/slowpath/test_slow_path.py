"""Phase 5 slow-path tests. Network, Kafka, Postgres, browser and CLIP are all faked; the only
real heavy component exercised is SHAP on the real Phase 2 model (skipped if the artifact is
missing, because model files are never committed)."""

from __future__ import annotations

import uuid
from pathlib import Path

import numpy as np
import pytest
from conftest import PUBLIC_IP, ROOT, make_scan_event

from aw import aggregator, bus, enrichment, ssrf, worker, writer  # type: ignore  # noqa: E402
from sbx import capture as sbx_capture  # type: ignore  # noqa: E402
from sbx import handler as sbx_handler  # type: ignore  # noqa: E402
from vis import handler as vis_handler  # type: ignore  # noqa: E402
from vis import matcher  # type: ignore  # noqa: E402

from guardurl_schemas import validate_event  # noqa: E402

PUBLIC = lambda host: [PUBLIC_IP]  # noqa: E731


# ------------------------------------------------------------------ SSRF guard
@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "100.64.0.1",
     "localhost", "db.internal", "printer.local", "::ffff:127.0.0.1"],
)
def test_ssrf_blocks_non_public_targets(host):
    with pytest.raises(ssrf.UnsafeTargetError):
        ssrf.assert_public_host(host, resolver=PUBLIC)


def test_ssrf_blocks_mixed_dns_answers():
    with pytest.raises(ssrf.UnsafeTargetError):
        ssrf.assert_public_host("evil.example", resolver=lambda h: [PUBLIC_IP, "10.1.2.3"])


def test_ssrf_allows_public_and_reports_resolution_failure():
    assert ssrf.assert_public_host("good.example", resolver=PUBLIC) == [PUBLIC_IP]

    def boom(host):
        raise OSError("nxdomain")

    with pytest.raises(ssrf.UnsafeTargetError):
        ssrf.assert_public_host("nope.example", resolver=boom)


# ------------------------------------------------------------------ enrichment
WHOIS_TEXT = "Registrar: Example Registrar\nCreation Date: {date}\nRegistry Expiry Date: 2099-01-01T00:00:00Z\n"


def fake_whois_factory(created: str):
    def client(server: str, query: str) -> str:
        if server == "whois.iana.org":
            return "refer: whois.fake-registry.test\n"
        return WHOIS_TEXT.format(date=created)

    return client


def test_parse_whois_extracts_age_and_registrar():
    parsed = enrichment.parse_whois(WHOIS_TEXT.format(date="2015-03-01T10:00:00Z"))
    assert parsed["status"] == "ok" and parsed["registrar"] == "Example Registrar"
    assert parsed["domain_age_days"] > 365 * 5


def test_parse_whois_missing_date_is_unavailable_not_young():
    assert enrichment.parse_whois("Domain: x.test\n")["status"] == "unavailable"


def test_build_enrichment_flags_new_domain_and_untrusted_cert():
    result = enrichment.build_enrichment(
        "brand-login.example.test",
        resolver=PUBLIC,
        whois_client=fake_whois_factory("2099-01-01"),
        tls_probe=lambda h, a: {"status": "ok", "verified": False, "verify_error": "self-signed"},
    )
    ids = {s["id"] for s in result["signals"]}
    assert {"domain_very_new", "tls_untrusted"} <= ids


def test_build_enrichment_never_probes_blocked_hosts():
    called = []
    result = enrichment.build_enrichment(
        "intranet.internal",
        resolver=PUBLIC,
        whois_client=lambda s, q: called.append(s) or "",
        tls_probe=lambda h, a: called.append("tls") or {},
    )
    assert result["dns"]["status"] == "blocked" and not called
    assert "internal_target" in {s["id"] for s in result["signals"]}


# ------------------------------------------------------------------ aggregator
def ctx_from(event, **kw):
    ctx = aggregator.ScanContext(
        tenant_id=event["tenant_id"], scan_id=event["scan_id"], url_hash=event["url_hash"],
        trace_id=event["trace_id"], raw_url=event["raw_url"], normalized_host=event["normalized_host"],
        fast_verdict=event["verdict"], fast_score=event["risk_score"],
        lexical_features=event["lexical_features"],
    )
    for k, v in kw.items():
        setattr(ctx, k, v)
    return ctx


OK_PROBES = {"dns": {"status": "ok"}, "tls": {"status": "ok"}, "whois": {"status": "ok"}}


def test_established_site_stays_benign():
    event = make_scan_event(verdict="BENIGN", risk_score=0.1)
    enr = {**OK_PROBES, "signals": [{"id": "tls_valid", "severity": "positive"}]}
    out = aggregator.decide(ctx_from(event, enrichment=enr, sandbox={"http_status": 200}))
    assert out["verdict"] == "BENIGN" and out["risk_score"] < 0.1


def test_new_domain_and_bad_cert_escalate():
    event = make_scan_event(risk_score=0.45)
    enr = {**OK_PROBES, "signals": [
        {"id": "domain_very_new", "severity": "high"}, {"id": "tls_untrusted", "severity": "high"}]}
    out = aggregator.decide(ctx_from(event, enrichment=enr, sandbox={"http_status": 200}))
    assert out["verdict"] == "PHISHING"
    assert any(a["id"] == "domain_very_new" for a in out["decision"]["adjustments"])


def test_brand_impersonation_blocks_positive_signal_rescue():
    event = make_scan_event(risk_score=0.5)
    enr = {**OK_PROBES, "signals": [{"id": "tls_valid", "severity": "positive"}]}
    vision = {"matched_brand": "ExampleBank", "is_official_domain": False}
    out = aggregator.decide(ctx_from(event, enrichment=enr, vision=vision, sandbox={}))
    assert out["verdict"] == "PHISHING" and out["matched_brand"] == "ExampleBank"
    assert all(a["delta"] > 0 for a in out["decision"]["adjustments"])


def test_official_domain_match_is_not_impersonation():
    event = make_scan_event(risk_score=0.1)
    vision = {"matched_brand": "ExampleBank", "is_official_domain": True}
    out = aggregator.decide(ctx_from(event, enrichment={**OK_PROBES, "signals": []}, vision=vision, sandbox={}))
    assert out["matched_brand"] is None and out["verdict"] == "BENIGN"


def test_all_probes_failing_in_uncertain_band_is_unknown_not_safe():
    event = make_scan_event(risk_score=0.5)
    bad = {"dns": {"status": "failed"}, "tls": {"status": "skipped"}, "whois": {"status": "unavailable"}, "signals": []}
    assert aggregator.decide(ctx_from(event, enrichment=bad))["verdict"] == "UNKNOWN"


def test_store_marks_stale_contexts():
    store = aggregator.AggregationStore(max_wait_seconds=10)
    ctx = ctx_from(make_scan_event())
    ctx.created_monotonic = 0.0
    store.open(ctx)
    assert store.stale(now_monotonic=11.0) == [ctx] and store.stale(now_monotonic=5.0) == []


# ------------------------------------------------------------------ worker end to end
class FakeConn:
    def __init__(self, rowcounts):
        self.executed, self._rowcounts = [], list(rowcounts)

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.executed.append((" ".join(sql.split())[:40], params))

    @property
    def rowcount(self):
        return self._rowcounts.pop(0) if self._rowcounts else 0

    def close(self):
        pass


def make_worker(pub, fake_writer=None):
    enr = {**OK_PROBES, "signals": [{"id": "domain_very_new", "severity": "high"}]}
    return worker.SlowPathWorker(
        publisher=pub, writer=fake_writer,
        explain=lambda feats: {"method": "tree_shap", "units": "log_odds", "base_value": 0.0, "top_features": []},
        enrich=lambda host: dict(enr),
    )


class RecordingWriter:
    def __init__(self):
        self.events = []

    def write_final(self, event):
        self.events.append(event)
        return "inserted"


def test_full_slow_path_without_screenshot_finalizes_and_persists():
    pub, rec = bus.InMemoryPublisher(), RecordingWriter()
    w = make_worker(pub, rec)
    scan = make_scan_event(risk_score=0.7)
    w.handle("url.scan.requested", scan)
    assert [t for t, _ in pub.events] == ["url.enrichment.completed"]
    sandbox = sbx_capture.build_sandbox_event(scan=scan, screenshot_key=None, dom_key=None, http_status=None)
    w.handle("url.sandbox.completed", sandbox)
    topics = [t for t, _ in pub.events]
    assert topics == ["url.enrichment.completed", "url.verdict.final"]
    final = pub.events[-1][1]
    validate_event("url.verdict.final", final)
    assert final["verdict"] in {"PHISHING", "MALICIOUS"} and rec.events and len(w.store) == 0


def test_worker_waits_for_vision_when_screenshot_exists():
    pub, rec = bus.InMemoryPublisher(), RecordingWriter()
    w = make_worker(pub, rec)
    scan = make_scan_event(risk_score=0.5)
    w.handle("url.scan.requested", scan)
    keys = sbx_capture.object_keys(scan["tenant_id"], scan["url_hash"], scan["scan_id"])
    w.handle("url.sandbox.completed", sbx_capture.build_sandbox_event(
        scan=scan, screenshot_key=keys.screenshot, dom_key=keys.dom, http_status=200))
    assert not rec.events and len(w.store) == 1
    vision = {k: scan[k] for k in ("tenant_id", "url_hash", "trace_id", "scan_id", "raw_url", "normalized_host")}
    vision.update(schema_version="1.0.0", event_id=str(uuid.uuid4()), occurred_at=scan["occurred_at"],
                  matched_brand="ExampleBank", official_domain="examplebank.test",
                  similarity=0.93, is_official_domain=False)
    w.handle("url.vision.completed", vision)
    final = pub.events[-1][1]
    assert final["matched_brand"] == "ExampleBank" and final["screenshot_s3_key"] == keys.screenshot
    assert final["verdict"] == "PHISHING"


def test_stale_scan_finalizes_with_available_evidence():
    pub, rec = bus.InMemoryPublisher(), RecordingWriter()
    w = make_worker(pub, rec)
    w.handle("url.scan.requested", make_scan_event(risk_score=0.4))
    for ctx in list(w.store._pending.values()):
        ctx.created_monotonic = 0.0
    assert w.flush_stale() == 1 and pub.events[-1][0] == "url.verdict.final"
    assert pub.events[-1][1]["enrichment_data"]["decision"]["complete"] is False


def test_unknown_sandbox_event_is_ignored_not_crashing():
    w = make_worker(bus.InMemoryPublisher())
    scan = make_scan_event()
    w.handle("url.sandbox.completed", sbx_capture.build_sandbox_event(
        scan=scan, screenshot_key=None, dom_key=None, http_status=None))


def test_dlq_envelope_is_schema_valid():
    pub = bus.InMemoryPublisher()
    pub.publish_dlq("url.scan.requested", make_scan_event(), "boom")
    validate_event("url.scan.requested.dlq", pub.dlq[0][1])


# ------------------------------------------------------------------ writer (RLS discipline)
def test_writer_sets_role_and_tenant_then_inserts_when_no_row():
    conn = FakeConn(rowcounts=[0])
    w = writer.ScanReportWriter(lambda: conn)
    event = {"scan_id": "s", "tenant_id": "t-1", "url_hash": "h", "raw_url": "u", "normalized_host": "h",
             "verdict": "BENIGN", "risk_score": 0.1, "lexical_features": {}, "enrichment_data": {},
             "shap_explanation": {}, "screenshot_s3_key": None, "occurred_at": "2026-01-01T00:00:00Z"}
    assert w.write_final(event) == "inserted"
    sqls = [s for s, _ in conn.executed]
    assert sqls[0].startswith("SET LOCAL ROLE guardurl_app") and sqls[1].startswith("SELECT set_config")
    assert conn.executed[1][1] == ("t-1",)
    assert sqls[2].startswith("UPDATE scan_reports") and sqls[3].startswith("INSERT INTO scan_reports")


def test_writer_is_idempotent_updates_existing_row():
    conn = FakeConn(rowcounts=[1])
    event = {"scan_id": "s", "tenant_id": "t", "url_hash": "h", "raw_url": "u", "normalized_host": "h",
             "verdict": "BENIGN", "risk_score": 0.1, "lexical_features": {}, "enrichment_data": {},
             "shap_explanation": {}, "screenshot_s3_key": None, "occurred_at": "2026-01-01T00:00:00Z"}
    assert writer.ScanReportWriter(lambda: conn).write_final(event) == "updated"
    assert not any(s.startswith("INSERT") for s, _ in conn.executed)


def test_writer_calls_partition_maintenance():
    conn = FakeConn([])
    writer.ScanReportWriter(lambda: conn).ensure_partitions()
    assert "ensure_scan_reports_partitions" in conn.executed[0][0]


# ------------------------------------------------------------------ sandbox
def test_sandbox_request_guard():
    assert sbx_capture.request_allowed("https://good.example/x", resolver=PUBLIC)
    for bad in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd",
                "ftp://good.example/", "http://localhost:8080/", "http://[::1]/"):
        assert not sbx_capture.request_allowed(bad, resolver=PUBLIC), bad
    assert not sbx_capture.request_allowed("http://sneaky.example/", resolver=lambda h: ["10.0.0.9"])


def test_sandbox_object_keys_are_tenant_prefixed():
    k = sbx_capture.object_keys("tenant", "h" * 64, "scan")
    assert k.screenshot == f"screenshots/tenant/{'h' * 64}/scan.png" and k.dom.startswith("dom/tenant/")


class MemStore:
    def __init__(self):
        self.objects = {}

    def put(self, key, data, content_type):
        self.objects[key] = (data, content_type)


def enrichment_event(scan, dns_status):
    return {**scan, "scan_stage": "ENRICHMENT", "enrichment_data": {"dns": {"status": dns_status}}, "shap_explanation": {}}


def test_sandbox_handler_skips_browser_for_blocked_host_but_still_reports():
    scan, store, pub = make_scan_event(), MemStore(), bus.InMemoryPublisher()
    out = sbx_handler.handle_enrichment_completed(
        enrichment_event(scan, "blocked"), capture=lambda u: pytest.fail("browser must not run"),
        store=store, publish=pub.publish)
    assert out["screenshot_s3_key"] is None and not store.objects and pub.events


def test_sandbox_handler_stores_artifacts():
    scan, store, pub = make_scan_event(), MemStore(), bus.InMemoryPublisher()
    out = sbx_handler.handle_enrichment_completed(
        enrichment_event(scan, "ok"), capture=lambda u: (b"\x89PNG", b"<html>", 200),
        store=store, publish=pub.publish)
    assert out["http_status"] == 200 and len(store.objects) == 2
    assert store.objects[out["screenshot_s3_key"]][1] == "image/png"


# ------------------------------------------------------------------ vision (synthetic vectors)
def _vec(seed):
    return np.random.default_rng(seed).normal(size=512).astype(np.float32)


def test_matcher_flags_lookalike_on_foreign_domain_and_ignores_official_domain():
    brand_vec = _vec(1)
    index = matcher.BrandIndex(["ExampleBank"], ["examplebank.com"], np.stack([brand_vec]))
    near = brand_vec + 0.05 * _vec(2)
    fake = index.match(near, "examplebank-login.evil.test")
    assert fake.matched_brand == "ExampleBank" and not fake.is_official_domain
    real = index.match(near, "secure.examplebank.com")
    assert real.matched_brand == "ExampleBank" and real.is_official_domain
    assert index.match(_vec(99), "other.test").matched_brand is None


def test_matcher_rejects_bad_embeddings():
    index = matcher.BrandIndex(["B"], ["b.test"], np.stack([_vec(1)]))
    with pytest.raises(ValueError):
        index.match(np.zeros(512, dtype=np.float32), "x.test")
    with pytest.raises(ValueError):
        index.match(np.ones(10, dtype=np.float32), "x.test")


def test_vision_handler_publishes_valid_event_and_skips_without_screenshot():
    brand = _vec(1)
    index = matcher.BrandIndex(["ExampleBank"], ["examplebank.test"], np.stack([brand]))

    class Emb:
        def embed_png(self, b):
            return brand

    scan, pub = make_scan_event(normalized_host="examplebank-help.evil.test"), bus.InMemoryPublisher()
    sandbox = sbx_capture.build_sandbox_event(scan=scan, screenshot_key="screenshots/x.png", dom_key=None, http_status=200)
    out = vis_handler.handle_sandbox_completed(sandbox, fetch=lambda k: b"png", embedder=Emb(), index=index, publish=pub.publish)
    assert out["matched_brand"] == "ExampleBank" and pub.events[0][0] == "url.vision.completed"
    none = sbx_capture.build_sandbox_event(scan=scan, screenshot_key=None, dom_key=None, http_status=None)
    assert vis_handler.handle_sandbox_completed(none, fetch=None, embedder=Emb(), index=index, publish=pub.publish) is None


# ------------------------------------------------------------------ contract
def test_vision_contract_rejects_unknown_fields_and_bad_similarity():
    scan = make_scan_event()
    good = {k: scan[k] for k in ("schema_version", "event_id", "tenant_id", "url_hash", "occurred_at",
                                 "trace_id", "scan_id", "raw_url", "normalized_host")}
    good.update(matched_brand=None, official_domain=None, similarity=0.2, is_official_domain=False)
    validate_event("url.vision.completed", good)
    with pytest.raises(Exception):
        validate_event("url.vision.completed", {**good, "extra": 1})
    with pytest.raises(Exception):
        validate_event("url.vision.completed", {**good, "similarity": 3})


# ------------------------------------------------------------------ real SHAP on the real model
MODEL = ROOT / "ml" / "models" / "lightgbm_fast.joblib"


@pytest.mark.skipif(not Path(MODEL).exists(), reason="Phase 2 model artifact not present (never committed)")
def test_real_shap_attribution_reconciles_with_model_margin():
    import joblib
    from aw.explain import load_attributor
    from guardurl_features import FEATURE_NAMES, extract

    url = "http://paypa1-secure-verify-account.xyz/login/update?session=1"
    row = np.asarray(extract([url]), dtype=np.float32)[0]
    features = dict(zip(FEATURE_NAMES, map(float, row)))
    result = load_attributor().explain(features, top_k=len(FEATURE_NAMES))
    margin = joblib.load(MODEL).predict(row.reshape(1, -1), raw_score=True)[0]
    total = result["base_value"] + sum(f["contribution"] for f in result["top_features"])
    assert abs(total - margin) < 1e-3  # SHAP additivity: base + sum(contrib) == raw log-odds
    assert result["top_features"][0]["direction"] in {"raises_risk", "lowers_risk"}
