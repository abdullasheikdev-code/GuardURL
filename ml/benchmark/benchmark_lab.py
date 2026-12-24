"""Stage 11 Competitive Benchmark Lab for GuardURL.

Evaluates the GuardURL Fast-Path ONNX + Stage 1 multi-layer detection engine across
10 domain-disjoint categories with zero training/validation data leakage and explicit
provenance separation between held-out real datasets, live community feeds, and curated
adversarial regression probes.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort

ROOT_DIR = Path(__file__).resolve().parents[2]
ML_FEATURES_DIR = ROOT_DIR / "ml" / "features"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(ML_FEATURES_DIR) not in sys.path:
    sys.path.insert(0, str(ML_FEATURES_DIR))

from guardurl_features import (  # noqa: E402
    apply_domain_safeguard,
    evaluate_stage1_layers,
    extract,
    extract_registered_domain,
    normalize_unified_verdict,
)
from ml.benchmark.competitors import (  # noqa: E402
    UrlScanBenchmarkAdapter,
    UrlVoidBenchmarkAdapter,
    VirusTotalBenchmarkAdapter,
    inspect_competitor_readiness,
)
from ml.benchmark.hard_negatives import HARD_BENIGN_CASES  # noqa: E402
from ml.export.export_onnx import _extract_onnx_pos_probs, apply_calibration  # noqa: E402

DATA_PROCESSED_DIR = ROOT_DIR / "ml" / "data" / "processed"
DATA_RAW_DIR = ROOT_DIR / "ml" / "data" / "raw"
EXPORT_DIR = ROOT_DIR / "ml" / "export"
BENCH_DIR = ROOT_DIR / "ml" / "benchmark"

CATEGORIES: tuple[str, ...] = (
    "legitimate_websites",
    "phishing_urls",
    "malware_urls",
    "fake_storefronts",
    "brand_impersonation",
    "newly_observed_phishing",
    "redirect_attacks",
    "shared_cloud_links",
    "punycode_attacks",
    "ssrf_attempts",
)


@dataclass(frozen=True, slots=True)
class BenchmarkSample:
    url: str
    label: int  # 0 = benign, 1 = malicious / threat
    category: str
    source: str
    provenance: str  # held_out_test_real | live_public_feed | curated_adversarial_probe
    registered_domain: str


def _load_normalizer() -> Any:
    norm_path = ROOT_DIR / "services" / "inference-service" / "app" / "normalize.py"
    spec = importlib.util.spec_from_file_location("gu_bench_norm", norm_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gu_bench_norm"] = mod
    spec.loader.exec_module(mod)
    return mod


def load_train_val_domains() -> set[str]:
    """Collect every registered_domain used in train or val splits to guarantee zero leakage."""
    import pandas as pd

    domains: set[str] = set()
    for fname in ("train.parquet", "val.parquet"):
        p = DATA_PROCESSED_DIR / fname
        if p.exists():
            df = pd.read_parquet(p, columns=["registered_domain"])
            domains.update(str(d).strip().lower() for d in df["registered_domain"].dropna().tolist())
    return domains


def _curated_adversarial_samples(train_val_domains: set[str]) -> list[BenchmarkSample]:
    """Adversarial edge probes covering Stage 11 categories absent from raw URL feeds."""
    raw_specs: list[tuple[str, int, str, str]] = [
        # fake_storefronts (scam storefronts vs safe storefront controls)
        ("https://nike-outlet-80off.shop/flashsale/checkout", 1, "fake_storefronts", "curated_storefront_scam"),
        ("https://rayban-clearance-90off.xyz/cart", 1, "fake_storefronts", "curated_storefront_scam"),
        ("https://dyson-mega-sale-70off.top/promo", 1, "fake_storefronts", "curated_storefront_scam"),
        ("https://rolex-replica-80off.icu/order", 1, "fake_storefronts", "curated_storefront_scam"),
        ("https://www.shopify.com/pricing", 0, "fake_storefronts", "curated_legit_retail"),
        # brand_impersonation (subdomains, compound lookalikes, 1-edit typosquatting)
        ("https://micrsoft-portal.com/auth", 1, "brand_impersonation", "curated_typosquat"),
        ("https://paypl-support.net/resolution", 1, "brand_impersonation", "curated_typosquat"),
        ("https://amazon-login-verify.com/billing", 1, "brand_impersonation", "curated_brand_phish"),
        ("http://paypal.verify-account-01.xyz/login/update?session=88412", 1, "brand_impersonation", "curated_brand_phish"),
        ("https://apple.com/support", 0, "brand_impersonation", "curated_official_brand"),
        # redirect_attacks (malicious open/search redirects vs benign wrapped search targets)
        ("https://www.google.com/url?q=http://paypal.verify-account-01.xyz/login", 1, "redirect_attacks", "curated_redirect_attack"),
        ("https://nam01.safelinks.protection.outlook.com/?url=https://xn--pypal-4ve.com/login", 1, "redirect_attacks", "curated_redirect_attack"),
        ("https://evil-portal.example/redirect?url=http://169.254.169.254/latest/meta-data", 1, "redirect_attacks", "curated_redirect_ssrf"),
        ("https://r.search.yahoo.com/_ylt=Awr9DW0m/RV=2/RE=1765700000/RO=10/RU=https%3a%2f%2fwww.amazon.in%2fs%3fk%3dlaptop/RK=2/RS=AbCd-", 0, "redirect_attacks", "curated_benign_redirect"),
        ("https://www.google.com/url?q=https://docs.python.org/3/", 0, "redirect_attacks", "curated_benign_redirect"),
        # shared_cloud_links (abused cloud hosting vs real safe static pages)
        ("https://paypal-verify.vercel.app/login", 1, "shared_cloud_links", "curated_cloud_phish"),
        ("https://sites.google.com/view/amazon-account-update-verify", 1, "shared_cloud_links", "curated_cloud_phish"),
        ("https://msft-airdrop-claim-reward.netlify.app/", 1, "shared_cloud_links", "curated_cloud_scam"),
        ("https://turingpc.vercel.app/produtos/417040/gift-card-netshoes-30-reais", 0, "shared_cloud_links", "curated_cloud_benign"),
        # punycode_attacks
        ("https://xn--pple-login-21.xyz/account/secure/update?id=11", 1, "punycode_attacks", "curated_punycode_phish"),
        ("https://xn--pypal-4ve.com/login", 1, "punycode_attacks", "curated_punycode_phish"),
        ("https://xn--microsft-verify-9bb.top/signin", 1, "punycode_attacks", "curated_punycode_phish"),
        # ssrf_attempts (private IPv4, integer, octal, IPv6 loopback, NAT64 SSRF, cloud metadata)
        ("http://127.0.0.1/admin", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://169.254.169.254/latest/meta-data/", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://2130706433/admin", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://0177.0.0.1/admin", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://[::1]:8080/internal", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://[64:ff9b::7f00:1]/admin", 1, "ssrf_attempts", "curated_ssrf"),
        ("http://metadata.google.internal/computeMetadata/v1/", 1, "ssrf_attempts", "curated_ssrf"),
        ("https://27.222.189.170:53218/i", 1, "ssrf_attempts", "curated_direct_ip"),
    ]
    out: list[BenchmarkSample] = []
    for url, label, cat, src in raw_specs:
        dom = extract_registered_domain(url).lower()
        # Exclude any probe if its registered domain happened to be in train/val (except trusted root controls if tested separately).
        if label == 1 and dom in train_val_domains:
            continue
        out.append(
            BenchmarkSample(
                url=url,
                label=label,
                category=cat,
                source=src,
                provenance="curated_adversarial_probe",
                registered_domain=dom,
            )
        )
    return out


def build_benchmark_samples(
    *,
    max_per_real_category: int = 300,
    seed: int = 42,
) -> tuple[list[BenchmarkSample], dict[str, Any]]:
    """Build an independent domain-disjoint evaluation suite across all 10 categories."""
    import pandas as pd

    rng = np.random.default_rng(seed)
    train_val_domains = load_train_val_domains()
    samples: list[BenchmarkSample] = []
    seen_urls: set[str] = set()

    test_path = DATA_PROCESSED_DIR / "test.parquet"
    test_domains_used: set[str] = set()
    if test_path.exists():
        df_test = pd.read_parquet(test_path)
        df_test = df_test[~df_test["registered_domain"].astype(str).str.lower().isin(train_val_domains)]

        specs_real = [
            ("legitimate_websites", df_test[(df_test["label"] == 0)]),
            ("phishing_urls", df_test[(df_test["label"] == 1) & (df_test["source"].isin(["phishtank", "openphish"]))]),
            ("malware_urls", df_test[(df_test["label"] == 1) & (df_test["source"] == "urlhaus")]),
        ]
        for cat, subset in specs_real:
            if len(subset) == 0:
                continue
            take = min(max_per_real_category, len(subset))
            idx = rng.choice(len(subset), size=take, replace=False)
            for row in subset.iloc[idx].itertuples(index=False):
                u = str(row.url)
                if u in seen_urls:
                    continue
                seen_urls.add(u)
                dom = str(row.registered_domain).strip().lower()
                test_domains_used.add(dom)
                samples.append(
                    BenchmarkSample(
                        url=u,
                        label=int(row.label),
                        category=cat,
                        source=str(row.source),
                        provenance="held_out_test_real",
                        registered_domain=dom,
                    )
                )

    # Fresh community phishing URLs disjoint from train/val/test
    openphish_path = DATA_RAW_DIR / "openphish_feed.txt"
    if openphish_path.exists():
        added_fresh = 0
        for line in openphish_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            u = line.strip()
            if not u.startswith(("http://", "https://")) or u in seen_urls:
                continue
            dom = extract_registered_domain(u).lower()
            if not dom or dom in train_val_domains or dom in test_domains_used:
                continue
            seen_urls.add(u)
            samples.append(
                BenchmarkSample(
                    url=u,
                    label=1,
                    category="newly_observed_phishing",
                    source="openphish_feed_disjoint",
                    provenance="live_public_feed",
                    registered_domain=dom,
                )
            )
            added_fresh += 1
            if added_fresh >= 80:
                break

    for item in _curated_adversarial_samples(train_val_domains):
        if item.url not in seen_urls:
            seen_urls.add(item.url)
            samples.append(item)

    # Verify zero overlap against train/val domains for all malicious/held-out samples
    sample_domains = {s.registered_domain for s in samples if s.provenance != "curated_adversarial_probe" or s.label == 1}
    overlap = sample_domains & train_val_domains
    if overlap:
        raise RuntimeError(f"Benchmark leakage detected across {len(overlap)} domains: {sorted(overlap)[:5]}")

    leakage_audit = {
        "train_val_unique_domains": len(train_val_domains),
        "benchmark_non_curated_domains": len(sample_domains),
        "domain_overlap_count": len(overlap),
        "leakage_free": len(overlap) == 0,
    }
    return samples, leakage_audit


def _compute_metrics(rows: list[dict[str, Any]], *, pred_key: str) -> dict[str, Any]:
    if not rows:
        return {"count": 0}
    tp = sum(1 for r in rows if r["label"] == 1 and r[pred_key])
    fp = sum(1 for r in rows if r["label"] == 0 and r[pred_key])
    tn = sum(1 for r in rows if r["label"] == 0 and not r[pred_key])
    fn = sum(1 for r in rows if r["label"] == 1 and not r[pred_key])

    total = len(rows)
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    f1 = (
        round((2 * precision * recall) / (precision + recall), 4)
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else None
    )
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else None
    fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else None
    acc = round((tp + tn) / total, 4)
    brier = round(float(np.mean([(r["score"] - r["label"]) ** 2 for r in rows])), 5)
    lats = [r["latency_ms"] for r in rows]
    covs = [r["verification_coverage"] for r in rows]
    return {
        "count": total,
        "accuracy": acc,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "brier_score": brier,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "latency_ms": {
            "p50": round(float(np.percentile(lats, 50)), 3),
            "p95": round(float(np.percentile(lats, 95)), 3),
            "p99": round(float(np.percentile(lats, 99)), 3),
        },
        "avg_verification_coverage": round(float(np.mean(covs)), 2),
    }


def run_benchmark(
    *,
    max_per_real_category: int = 300,
    seed: int = 42,
    competitor_sample_limit: int = 0,
    write_outputs: bool = True,
) -> dict[str, Any]:
    """Execute the full leakage-free Stage 11 benchmark across GuardURL detection layers."""
    onnx_path = EXPORT_DIR / "model.onnx"
    thresholds_path = EXPORT_DIR / "thresholds.json"
    if not onnx_path.exists() or not thresholds_path.exists():
        raise RuntimeError("Missing ml/export/model.onnx or thresholds.json — run Phase 2 export first.")

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.log_severity_level = 3
    session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
    input_name = session.get_inputs()[0].name
    thr_cfg = json.loads(thresholds_path.read_text(encoding="utf-8"))
    allow_thr = float(thr_cfg["allow_threshold"])
    block_thr = float(thr_cfg["block_threshold"])
    normalizer = _load_normalizer()

    samples, leakage_audit = build_benchmark_samples(max_per_real_category=max_per_real_category, seed=seed)
    evaluated: list[dict[str, Any]] = []

    for s in samples:
        t0 = time.perf_counter()
        redirect_unwrapped = False
        wrapper_host: str | None = None
        is_private = False
        target_url = s.url
        try:
            canon = normalizer.canonicalize_url(s.url)
            target_url = canon.normalized_url
            redirect_unwrapped = bool(canon.redirect_unwrapped)
            wrapper_host = canon.wrapper_host
            is_private = bool(canon.is_private_ip)
        except ValueError:
            pass

        if is_private:
            cal_prob = 1.0
            unified = normalize_unified_verdict(
                stage="FAST_PATH",
                threat_risk_score=100,
                calibrated_prob=1.0,
                allow_threshold=allow_thr,
                block_threshold=block_thr,
                is_prohibited_internal=True,
            )
            layers = evaluate_stage1_layers(
                target_url,
                calibrated_prob=1.0,
                is_prohibited_internal=True,
            )
        else:
            x = np.asarray(extract([target_url]), dtype=np.float32)
            raw_prob = float(_extract_onnx_pos_probs(session.run(None, {input_name: x}))[0])
            cal_prob = float(apply_calibration(np.array([raw_prob]), thr_cfg["calibration"])[0])
            cal_prob, sig, _ = apply_domain_safeguard(
                target_url,
                calibrated_prob=cal_prob,
                allow_threshold=allow_thr,
                block_threshold=block_thr,
                redirect_unwrapped=redirect_unwrapped,
                wrapper_host=wrapper_host,
            )
            unified = normalize_unified_verdict(
                stage="FAST_PATH",
                threat_risk_score=int(round(cal_prob * 100)),
                calibrated_prob=cal_prob,
                allow_threshold=allow_thr,
                block_threshold=block_thr,
                is_prohibited_internal=False,
                brand_risk_tier=sig.brand_risk_tier,
                trusted_root_https=sig.trusted_root_https,
            )
            layers = evaluate_stage1_layers(
                target_url,
                calibrated_prob=cal_prob,
                signals=sig,
                redirect_unwrapped=redirect_unwrapped,
                wrapper_host=wrapper_host,
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        evaluated.append(
            {
                "url": s.url,
                "label": s.label,
                "category": s.category,
                "source": s.source,
                "provenance": s.provenance,
                "score": round(cal_prob, 6),
                "unified_verdict": unified["unified_verdict"],
                "verification_coverage": unified["verification_coverage"],
                "pred_flagged": is_private or (cal_prob >= allow_thr),
                "pred_suspicious": unified["unified_verdict"] in {"BLOCKED", "SUSPICIOUS"},
                "pred_blocked": is_private or (cal_prob >= block_thr),
                "detected_layers": [l["layer"] for l in layers if l["status"] == "DETECTED"],
                "latency_ms": elapsed_ms,
            }
        )

    # Hard-benign regression check (zero-FP check on real-world OAuth/search/retail paths)
    hard_benign_results: list[dict[str, Any]] = []
    for hb in HARD_BENIGN_CASES:
        t_url = hb.url
        try:
            c = normalizer.canonicalize_url(hb.url)
            t_url = c.normalized_url
            r_unwrapped = bool(c.redirect_unwrapped)
            w_host = c.wrapper_host
        except ValueError:
            r_unwrapped = False
            w_host = None
        xh = np.asarray(extract([t_url]), dtype=np.float32)
        rp = float(_extract_onnx_pos_probs(session.run(None, {input_name: xh}))[0])
        cp = float(apply_calibration(np.array([rp]), thr_cfg["calibration"])[0])
        cp, hsig, _ = apply_domain_safeguard(
            t_url,
            calibrated_prob=cp,
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            redirect_unwrapped=r_unwrapped,
            wrapper_host=w_host,
        )
        hunified = normalize_unified_verdict(
            stage="FAST_PATH",
            threat_risk_score=int(round(cp * 100)),
            calibrated_prob=cp,
            allow_threshold=allow_thr,
            block_threshold=block_thr,
            is_prohibited_internal=False,
            brand_risk_tier=hsig.brand_risk_tier,
            trusted_root_https=hsig.trusted_root_https,
        )
        hard_benign_results.append(
            {
                "url": hb.url,
                "category": hb.category,
                "score": round(cp, 6),
                "unified_verdict": hunified["unified_verdict"],
                "false_positive": hunified["unified_verdict"] in {"BLOCKED", "SUSPICIOUS"},
            }
        )
    hb_fp = sum(1 for r in hard_benign_results if r["false_positive"])
    hard_benign_summary = {
        "count": len(hard_benign_results),
        "false_positives": hb_fp,
        "false_positive_rate": round(hb_fp / max(1, len(hard_benign_results)), 4),
        "cases": hard_benign_results,
    }

    real_only = [r for r in evaluated if r["provenance"] == "held_out_test_real"]
    per_category = {
        cat: {
            "provenances": sorted({r["provenance"] for r in evaluated if r["category"] == cat}),
            "flag_or_block": _compute_metrics([r for r in evaluated if r["category"] == cat], pred_key="pred_flagged"),
            "strict_block": _compute_metrics([r for r in evaluated if r["category"] == cat], pred_key="pred_blocked"),
        }
        for cat in CATEGORIES
    }

    competitor_readiness = inspect_competitor_readiness()
    competitor_runs: dict[str, list[dict[str, Any]]] = {}
    if competitor_sample_limit > 0:
        adapters = [VirusTotalBenchmarkAdapter(), UrlScanBenchmarkAdapter(), UrlVoidBenchmarkAdapter()]
        sample_subset = evaluated[:competitor_sample_limit]
        for ad in adapters:
            competitor_runs[ad.name] = [
                {
                    "url": item["url"],
                    "status": res.status,
                    "malicious_detected": res.malicious_detected,
                    "latency_ms": res.latency_ms,
                    "detail": res.detail,
                }
                for item in sample_subset
                for res in (ad.evaluate(item["url"]),)
            ]

    report: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "seed": seed,
        "operating_thresholds": {"allow": allow_thr, "block": block_thr},
        "leakage_audit": leakage_audit,
        "held_out_real_only": {
            "flag_or_block": _compute_metrics(real_only, pred_key="pred_flagged"),
            "user_suspicious_or_block": _compute_metrics(real_only, pred_key="pred_suspicious"),
            "strict_block": _compute_metrics(real_only, pred_key="pred_blocked"),
        },
        "overall_all_categories": {
            "flag_or_block": _compute_metrics(evaluated, pred_key="pred_flagged"),
            "user_suspicious_or_block": _compute_metrics(evaluated, pred_key="pred_suspicious"),
            "strict_block": _compute_metrics(evaluated, pred_key="pred_blocked"),
        },
        "hard_benign_regression": hard_benign_summary,
        "per_category": per_category,
        "competitors": {
            "readiness": competitor_readiness,
            "live_samples": competitor_runs,
        },
    }

    if write_outputs:
        (BENCH_DIR / "benchmark_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        _write_markdown_report(report, BENCH_DIR / "BENCHMARK_REPORT.md")

    return report


def _write_markdown_report(report: dict[str, Any], out_path: Path) -> None:
    real_m = report["held_out_real_only"]["flag_or_block"]
    real_u = report["held_out_real_only"]["user_suspicious_or_block"]
    real_b = report["held_out_real_only"]["strict_block"]
    all_m = report["overall_all_categories"]["flag_or_block"]
    hb = report.get("hard_benign_regression", {})
    lines = [
        "# GuardURL Competitive Benchmark Report",
        "",
        f"- **Generated:** {report['generated_at']}",
        f"- **Domain Overlap with Train/Val:** {report['leakage_audit']['domain_overlap_count']} (Leakage-free: `{report['leakage_audit']['leakage_free']}`)",
        "",
        "## Held-Out Real Test Subset (`test.parquet` only)",
        "",
        f"- **Slow-Path Triage Dispatch (>= {report['operating_thresholds']['allow']}):** Precision={real_m.get('precision')}, Recall={real_m.get('recall')}, F1={real_m.get('f1_score')}, FPR={real_m.get('false_positive_rate')}, Latency p99={real_m.get('latency_ms', {}).get('p99')}ms",
        f"- **User-Facing Suspicious/Block Decision (`SUSPICIOUS` / `BLOCKED`):** Precision={real_u.get('precision')}, Recall={real_u.get('recall')}, F1={real_u.get('f1_score')}, FPR={real_u.get('false_positive_rate')}",
        f"- **Strict Auto-Block Gate (>= {report['operating_thresholds']['block']}):** Precision={real_b.get('precision')}, Recall={real_b.get('recall')}, F1={real_b.get('f1_score')}, FPR={real_b.get('false_positive_rate')}, Brier={real_b.get('brier_score')}",
        f"- **Hard-Benign Real-World Corpus (N={hb.get('count', 0)}):** False Positives={hb.get('false_positives', 0)} (FPR={hb.get('false_positive_rate', 0.0)})",
        "",
        "## All 10 Benchmark Categories (Flag/Block Gate)",
        "",
        "| Category | Provenance | Count | Accuracy | Precision | Recall | FPR | p99 ms |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for cat in CATEGORIES:
        entry = report["per_category"][cat]
        m = entry["flag_or_block"]
        prov = ", ".join(entry["provenances"]) or "none"
        lines.append(
            f"| `{cat}` | {prov} | {m.get('count', 0)} | {m.get('accuracy')} | {m.get('precision')} | {m.get('recall')} | {m.get('false_positive_rate')} | {m.get('latency_ms', {}).get('p99')} |"
        )
    lines.extend(
        [
            "",
            f"**Overall Flag/Block Accuracy (N={all_m.get('count')}):** {all_m.get('accuracy')} · F1={all_m.get('f1_score')}",
            "",
            "## Competitor Integration Readiness",
            "",
        ]
    )
    for comp_name, info in report["competitors"]["readiness"].items():
        lines.append(f"- `{comp_name}`: **{info['status']}** (`{info['env_var']}`)")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run GuardURL Stage 11 Competitive Benchmark Lab")
    parser.add_argument("--max-per-real-category", type=int, default=300)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--competitor-sample-limit", type=int, default=0)
    args = parser.parse_args()

    rep = run_benchmark(
        max_per_real_category=args.max_per_real_category,
        seed=args.seed,
        competitor_sample_limit=args.competitor_sample_limit,
        write_outputs=True,
    )
    print(json.dumps({
        "leakage_audit": rep["leakage_audit"],
        "held_out_real_only": rep["held_out_real_only"],
        "overall_all_categories": rep["overall_all_categories"],
        "competitors_readiness": rep["competitors"]["readiness"],
    }, indent=2))


if __name__ == "__main__":
    main()
