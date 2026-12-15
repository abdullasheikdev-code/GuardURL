# GuardURL ML Core (`ml/`)

- **Owner Phase:** Phase 2 (Data & ML Core) + Phase 7 (MLOps / Evidently Drift Monitoring)
- **Status:** Phase 2 implemented (`ml/data`, `ml/features`, `ml/models`, `ml/training`, `ml/export`); `ml/monitoring` is a Phase 7 stub.

## Structure

- `ml/features/` — Installable `guardurl-features` library (`FEATURE_VERSION = "1.0.0"`, `feature_schema.json`, `brands.json`). Zero runtime network calls; used identically by training and `inference-service`.
- `ml/data/` — Real-feed ingestion (`OpenPhish`, `URLhaus`, `PhishTank`, `Tranco`, `Common Crawl CDX`), URL canonicalization & cross-host conflict removal, `DATA_SOURCES.md`, and registered-domain + temporal splitting.
- `ml/models/` — Evaluation metrics (`PR-AUC`, `ROC-AUC`, Brier, precision/recall @ 0.1% & 1.0% FPR, realistic 1% malicious prior reweighting), operating threshold derivation, calibration plots, SHAP artifacts, and saved checkpoints (gitignored / DVC-tracked).
- `ml/training/` — Reproducible Optuna-tuned LightGBM training, Logistic Regression baseline, host-only leakage ablation, probability calibration on `val` only, SHAP summary, error analysis, and MLflow logging.
- `ml/export/` — ONNX export (`model.onnx`), `feature_schema.json`, `thresholds.json`, `model_card.md`, `>= 10,000`-row ONNX vs LightGBM parity verification (`<= 1e-5`), and CPU single-row/batch latency benchmark.
- `ml/monitoring/` — Reserved for Phase 7 Evidently drift detection.

## Setup (Python 3.11)

### PowerShell (Windows)

```powershell
py -3.11 -m venv ml\.venv
ml\.venv\Scripts\python.exe -m pip install --upgrade pip
ml\.venv\Scripts\python.exe -m pip install -r ml\requirements.txt
ml\.venv\Scripts\python.exe -m pip install --no-build-isolation --no-deps -e .\ml\features
```

### Bash (Linux / macOS / WSL)

```bash
python3.11 -m venv ml/.venv
ml/.venv/bin/python -m pip install --upgrade pip
ml/.venv/bin/python -m pip install -r ml/requirements.txt
ml/.venv/bin/python -m pip install --no-build-isolation --no-deps -e ./ml/features
```

## Required Data Credentials (URLhaus)

abuse.ch discontinued unauthenticated URLhaus exports on **21 October 2026** (returning HTTP `410`). Before running ingestion:

1. Register for a free `Auth-Key` at https://auth.abuse.ch/ and set `URLHAUS_AUTH_KEY=<your-key>` in your `.env` file (or shell environment), **or**
2. Manually download `https://urlhaus-api.abuse.ch/v2/files/exports/<YOUR-AUTH-KEY>/recent.csv` and save it as `ml/data/raw/urlhaus_recent.csv`.

GuardURL never fabricates or synthesizes dataset rows; `python -m ml.data.ingest` stops cleanly if a feed is missing.

## End-to-End Pipeline

### PowerShell (Windows)

```powershell
# 1. Run fixture unit, zero-leakage, determinism, and ONNX parity tests
ml\.venv\Scripts\python.exe -m pytest -v tests/ml

# 2. Ingest real threat-intel + benign path/query feeds and clean into ml/data/processed/urls.parquet
ml\.venv\Scripts\python.exe -m ml.data.ingest

# 3. Create leakage-free registered_domain + temporal splits (train/val/test.parquet)
ml\.venv\Scripts\python.exe -m ml.data.split

# 4. Train Logistic Regression baseline, host-only ablation, and Optuna LightGBM + calibration + SHAP
ml\.venv\Scripts\python.exe -m ml.training.train_fast

# 5. Export ONNX, verify >=10k probability parity, benchmark CPU latency, register `guardurl-fast-path`
ml\.venv\Scripts\python.exe -m ml.export.export_onnx

# 6. Optional: launch local MLflow UI backed by sqlite:///mlflow.db
ml\.venv\Scripts\python.exe -m mlflow ui --backend-store-uri sqlite:///mlflow.db --host 127.0.0.1 --port 5000
```

### Bash (Linux / macOS / WSL) — direct Python or Makefile wrappers

```bash
make test-ml
make data
make train-fast
make export
make mlflow-ui
```

## DVC Local Remote

Large processed datasets (`ml/data/processed/*.parquet`) and exported binaries (`ml/export/model.onnx`) are never committed to Git. Track them locally with DVC:

```bash
dvc add ml/data/processed/urls.parquet ml/export/model.onnx
dvc push
```

The default DVC remote (`local_remote`) points to `.dvc-remote/` (gitignored). Note that `tests/ml/fixtures/sample_urls.csv` is a clearly labeled synthetic test fixture committed solely for offline CI parity and split-leakage unit tests.
