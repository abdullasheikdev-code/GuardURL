# Phase 7: MLOps Drift Monitoring & Challenger Retraining

- **Owner Phase:** Phase 7 (MLOps & copilot)
- **Tech:** Python, SciPy (KS / PSI / Wasserstein), scikit-learn Char-MLP, MLflow (`sqlite:///mlflow.db`)

## Modules
- `drift_monitor.py`: Computes Population Stability Index (PSI), Kolmogorov-Smirnov 2-sample tests, and Wasserstein prediction shift across all 25 lexical features and calibrated probabilities (`val.parquet` baseline vs `test.parquet` or live traffic batch), logging results to MLflow (`guardurl-drift-monitoring`).
- `retrain_pipeline.py`: Runs analyst feedback domain-leakage validation and benchmarks a Hybrid Char-MLP Neural + LightGBM Challenger against the active Champion (`guardurl-fast-path`), enforcing an explicit promotion gate (`READY_FOR_SHADOW_CANARY` vs `KEEP_CHAMPION`).

## Commands
```powershell
ml\.venv\Scripts\python.exe -m ml.monitoring.drift_monitor
ml\.venv\Scripts\python.exe -m ml.monitoring.retrain_pipeline
```
