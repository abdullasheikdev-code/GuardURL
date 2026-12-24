"""Fetch GuardURL ML artifacts cleanly for cloud containers (Render, Docker, CI).

Priority order:
1. Local files already present (`ml/export/model.onnx` & `ml/export/thresholds.json`) -> exit 0.
2. `GUARDURL_ARTIFACTS_URL`: HTTPS tarball (`.tar.gz`/`.tgz`) or `.zip` containing
   `ml/export/*` and optionally `ml/models/*` (or top-level `export/` & `models/`).
3. `GUARDURL_ARTIFACTS_S3_URI`: delegates to `scripts/fetch_artifacts_s3.sh` if `aws` CLI exists.

When no artifact source is configured, exits non-zero only if `--strict` is passed;
otherwise prints a clear warning so `workbench-api` can boot in degraded mode and serve
infrastructure/schema/deep-verification diagnostics until artifacts are attached.
"""

from __future__ import annotations

import argparse
import io
import os
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
REQUIRED_FILES = (
    ROOT_DIR / "ml" / "export" / "model.onnx",
    ROOT_DIR / "ml" / "export" / "thresholds.json",
)


def _artifacts_present() -> bool:
    return all(p.exists() and p.stat().st_size > 0 for p in REQUIRED_FILES)


def _safe_target_path(rel_name: str) -> Path | None:
    cleaned = rel_name.strip().lstrip("./").replace("\\", "/")
    if not cleaned or cleaned.endswith("/"):
        return None
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        return None
    if parts[0] in {"export", "models"}:
        parts = ["ml", *parts]
    if parts[0] != "ml" or len(parts) < 3 or parts[1] not in {"export", "models"}:
        return None
    candidate = (ROOT_DIR / Path(*parts)).resolve()
    ml_root = (ROOT_DIR / "ml").resolve()
    if ml_root not in candidate.parents:
        return None
    return candidate


def _download_bundle(url: str) -> None:
    if not url.startswith("https://"):
        raise ValueError("GUARDURL_ARTIFACTS_URL must use https://")
    req = urllib.request.Request(url, headers={"User-Agent": "guardurl-artifact-fetcher/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310 - explicit https check above
        raw = resp.read(150 * 1024 * 1024)

    lower = url.lower().split("?", 1)[0]
    extracted = 0
    if lower.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist():
                target = _safe_target_path(info.filename)
                if target is None or info.is_dir():
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(info))
                extracted += 1
    else:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                target = _safe_target_path(member.name)
                if target is None:
                    continue
                src = tf.extractfile(member)
                if src is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(src.read())
                extracted += 1

    print(f"[fetch_artifacts] Extracted {extracted} artifact files from bundle.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch GuardURL ONNX/LightGBM artifacts if missing.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if artifacts remain unavailable.")
    args = parser.parse_args()

    if _artifacts_present():
        print("[fetch_artifacts] Model artifacts already present.")
        return 0

    bundle_url = os.getenv("GUARDURL_ARTIFACTS_URL", "").strip()
    s3_uri = os.getenv("GUARDURL_ARTIFACTS_S3_URI", "").strip()

    if bundle_url:
        try:
            print("[fetch_artifacts] Downloading model artifact bundle from GUARDURL_ARTIFACTS_URL...")
            _download_bundle(bundle_url)
        except Exception as exc:
            print(f"[fetch_artifacts] ERROR downloading GUARDURL_ARTIFACTS_URL: {exc}", file=sys.stderr)
    elif s3_uri:
        script = ROOT_DIR / "scripts" / "fetch_artifacts_s3.sh"
        if script.exists():
            subprocess.run(["bash", str(script)], cwd=str(ROOT_DIR), check=False)

    if _artifacts_present():
        print("[fetch_artifacts] Ready: ml/export/model.onnx and thresholds.json present.")
        return 0

    msg = (
        "[fetch_artifacts] WARNING: ml/export/model.onnx or thresholds.json missing. "
        "Set GUARDURL_ARTIFACTS_URL (HTTPS .tar.gz/.zip) or GUARDURL_ARTIFACTS_S3_URI."
    )
    print(msg, file=sys.stderr)
    return 1 if args.strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
