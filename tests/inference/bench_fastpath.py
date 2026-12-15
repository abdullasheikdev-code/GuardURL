"""Real-HTTP fast-path latency benchmark against running GuardURL inference-service."""

from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import numpy as np


def _run_benchmark(base_url: str, concurrency: int, total_requests: int) -> dict[str, Any]:
    timeout = httpx.Timeout(5.0)
    with httpx.Client(base_url=base_url, timeout=timeout) as bootstrap_client:
        auth_res = bootstrap_client.post("/v1/auth/session", json={"demo_profile": "soc_admin"})
        auth_res.raise_for_status()
        token = auth_res.json()["access_token"]

    headers = {"Authorization": f"Bearer {token}"}
    clients = [httpx.Client(base_url=base_url, headers=headers, timeout=timeout) for _ in range(concurrency)]
    urls = [
        "https://docs.python.org/3/library/urllib.parse.html",
        "http://paypal.verify-account-01.xyz/login/update?session=88412",
        "http://27.222.189.170:53218/i",
        "https://turingpc.vercel.app/produtos/417040/gift-card-netshoes-30-reais",
        "https://github.com/fastapi/fastapi",
        "https://xn--pple-login-21.xyz/account/secure/update?id=11",
    ]
    try:
        # Warm TCP keep-alive connections + model cache
        for client in clients:
            for u in urls:
                client.post("/v1/scan", json={"url": u, "include_features": False})

        latencies: list[float] = []
        service_latencies: list[float] = []
        tiers: dict[str, int] = {}
        failures = 0

        def worker(idx: int) -> tuple[bool, float, float, str]:
            client = clients[idx % concurrency]
            if idx % 10 < 7:
                url = urls[idx % len(urls)]
            else:
                url = f"https://sub{idx}.bench-url-corp.example.org/portal/item/{idx}"
            t0 = time.perf_counter()
            try:
                resp = client.post(
                    "/v1/scan",
                    json={"url": url, "include_features": False},
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if resp.status_code != 200:
                    return False, elapsed_ms, 0.0, ""
                data = resp.json()
                return True, elapsed_ms, float(data["latency_ms"]["total"]), str(data["cache_tier"])
            except httpx.HTTPError:
                return False, 0.0, 0.0, ""

        t_wall_0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            outcomes = list(pool.map(worker, range(total_requests)))
        wall_sec = max(time.perf_counter() - t_wall_0, 1e-6)

        for ok, http_ms, svc_ms, tier in outcomes:
            if not ok:
                failures += 1
                continue
            latencies.append(http_ms)
            service_latencies.append(svc_ms)
            tiers[tier] = tiers.get(tier, 0) + 1
    finally:
        for client in clients:
            client.close()

    arr_http = np.asarray(latencies, dtype=np.float64)
    arr_svc = np.asarray(service_latencies, dtype=np.float64)
    return {
        "base_url": base_url,
        "concurrency": concurrency,
        "total_requests": total_requests,
        "succeeded": len(latencies),
        "failed": failures,
        "rps": round(len(latencies) / wall_sec, 2),
        "http_roundtrip_ms": {
            "p50": round(float(np.percentile(arr_http, 50)), 4) if len(arr_http) else 0.0,
            "p95": round(float(np.percentile(arr_http, 95)), 4) if len(arr_http) else 0.0,
            "p99": round(float(np.percentile(arr_http, 99)), 4) if len(arr_http) else 0.0,
            "mean": round(float(statistics.mean(latencies)), 4) if latencies else 0.0,
        },
        "service_internal_ms": {
            "p50": round(float(np.percentile(arr_svc, 50)), 4) if len(arr_svc) else 0.0,
            "p95": round(float(np.percentile(arr_svc, 95)), 4) if len(arr_svc) else 0.0,
            "p99": round(float(np.percentile(arr_svc, 99)), 4) if len(arr_svc) else 0.0,
        },
        "cache_tiers": tiers,
        "sla_target_ms": 25.0,
        "sla_passed": bool(len(arr_http) and float(np.percentile(arr_http, 99)) < 25.0),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark GuardURL Phase 3 HTTP fast path.")
    parser.add_argument("--url", default=os.getenv("GUARDURL_INFERENCE_URL", "http://127.0.0.1:8001"))
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--requests", type=int, default=300)
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    result = _run_benchmark(args.url, args.concurrency, args.requests)
    encoded = json.dumps(result, indent=2)
    print(encoded)
    if args.out:
        Path(args.out).write_text(encoded + "\n", encoding="utf-8")
    return 0 if result["sla_passed"] and result["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
