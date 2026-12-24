"""Package local trained ML artifacts into a clean tar.gz bundle for Render/GitHub Releases."""

from __future__ import annotations

import argparse
import tarfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
ARTIFACT_GLOBS = (
    "ml/export/model.onnx",
    "ml/export/thresholds.json",
    "ml/export/feature_schema.json",
    "ml/export/export_summary.json",
    "ml/export/model_card.md",
    "ml/models/lightgbm_fast.joblib",
    "ml/models/calibrator.joblib",
    "ml/models/baseline_logreg.joblib",
    "ml/models/evaluation_report.json",
    "ml/models/thresholds.json",
    "ml/models/calibration_curve.png",
    "ml/models/shap_summary.png",
    "ml/models/shap_summary_no_tld.png",
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Package GuardURL ML artifacts into a tar.gz bundle.")
    parser.add_argument(
        "--output",
        default=str(ROOT_DIR / "guardurl-ml-artifacts-v1.tar.gz"),
        help="Destination archive path",
    )
    args = parser.parse_args()

    out_path = Path(args.output).resolve()
    included = 0
    with tarfile.open(out_path, "w:gz") as tf:
        for rel in ARTIFACT_GLOBS:
            target = ROOT_DIR / rel
            if target.exists() and target.is_file():
                tf.add(target, arcname=rel)
                included += 1

    if included == 0:
        print("No local ML artifacts found to package.", flush=True)
        return 1

    size_mb = out_path.stat().st_size / (1024 * 1024)
    print(f"Packaged {included} artifact files into {out_path} ({size_mb:.2f} MB).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
