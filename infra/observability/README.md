# GuardURL Observability Stack

- **Owner Phase:** Phase 8 (Scale & Hardening)
- **Contents:**
  - `otel-collector-config.yaml`: OpenTelemetry OTLP gRPC/HTTP collector exporting Prometheus metrics and trace spans cleanly.
  - `prometheus.yml`: Scrape targets for `control-plane` (`/actuator/prometheus`), `inference-service` (`/metrics`), and OTel Collector (`:8889`).
  - `grafana-dashboard.json`: Latency SLA (`<25ms` fast path, `<40ms` E2E), cache tier hit ratio, and Kafka consumer lag panels.
