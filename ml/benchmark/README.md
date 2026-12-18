# GuardURL Stage 11 — Competitive Benchmark Lab

Reproducible, leakage-guarded benchmark harness evaluating GuardURL across all 10 threat
and legitimate traffic categories while reporting provenance honestly.

## Leakage Rules

- Loads `registered_domain` values from `ml/data/processed/train.parquet` and `val.parquet`.
- Enforces zero domain overlap between training/validation splits and every benchmark sample.
- Separates held-out real test telemetry (`held_out_test_real`), non-overlapping fresh community
  feed entries (`live_public_feed`), and curated adversarial regression probes
  (`curated_adversarial_probe`).

## Usage

```bash
python -m ml.benchmark.benchmark_lab
```

To include opt-in competitor adapters (requires explicit API keys and respects vendor rate limits):

```bash
GUARDURL_BENCHMARK_LIVE_COMPETITORS=true VIRUSTOTAL_API_KEY=... python -m ml.benchmark.benchmark_lab --competitor-sample-limit 5
```

Outputs `ml/benchmark/benchmark_report.json` and `ml/benchmark/BENCHMARK_REPORT.md`.
