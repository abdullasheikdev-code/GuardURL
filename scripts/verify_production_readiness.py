"""Phase 10 Automated Production-Readiness & Security Gate Audit Script."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def check_artifacts() -> dict[str, bool]:
    return {
        "onnx_fast_model": (ROOT / "ml" / "export" / "model.onnx").exists(),
        "thresholds_json": (ROOT / "ml" / "export" / "thresholds.json").exists(),
        "ensemble_bundle": (ROOT / "ml" / "models" / "ensemble_bundle.joblib").exists(),
        "ensemble_report": (ROOT / "ml" / "models" / "ensemble_report.json").exists(),
        "benchmark_report": (ROOT / "ml" / "benchmark" / "benchmark_report.json").exists(),
        "migration_001_init": (ROOT / "infra" / "docker" / "init-db.sql").exists(),
        "migration_002_graph": (ROOT / "infra" / "docker" / "migrations" / "002_threat_graph.sql").exists(),
        "migration_003_files": (ROOT / "infra" / "docker" / "migrations" / "003_file_intelligence.sql").exists(),
        "migration_004_soc": (ROOT / "infra" / "docker" / "migrations" / "004_soc_cases_hunting.sql").exists(),
        "k8s_gvisor_sandbox": (ROOT / "infra" / "k8s" / "sandbox-gvisor-runtime.yaml").exists(),
        "k6_load_script": (ROOT / "tests" / "load" / "k6_fast_path.js").exists(),
    }


def check_live_endpoints() -> dict[str, Any]:
    targets = {
        "web_dashboard": "http://127.0.0.1:3000/",
        "workbench_api": "http://127.0.0.1:8000/api/v1/overview",
        "inference_service": "http://127.0.0.1:8001/healthz",
        "control_plane": "http://127.0.0.1:8085/health",
        "realtime_service": "http://127.0.0.1:8090/health",
        "copilot_service": "http://127.0.0.1:8095/healthz",
    }
    status_map: dict[str, Any] = {}
    for name, url in targets.items():
        try:
            with urllib.request.urlopen(url, timeout=10.0) as resp:
                status_map[name] = {"up": resp.status == 200, "http_status": resp.status}
        except Exception as exc:  # noqa: BLE001
            status_map[name] = {"up": False, "error": exc.__class__.__name__}
    return status_map


def main() -> int:
    arts = check_artifacts()
    live = check_live_endpoints()
    report = {
        "artifacts": arts,
        "all_artifacts_present": all(arts.values()),
        "live_services": live,
    }
    print(json.dumps(report, indent=2))
    return 0 if all(arts.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
