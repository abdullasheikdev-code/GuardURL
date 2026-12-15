# GuardURL Kubernetes & KEDA Manifests

- **Owner Phase:** Phase 8 (Scale & Hardening)
- **Contents:** Zero-trust `NetworkPolicy` isolation (`sandbox-ssrf-egress-isolation` blocks RFC1918 and cloud metadata), non-root `Deployment`/`Service` manifests (`deployments-core.yaml`), CPU HPAs (`control-plane`, `inference-service`), and KEDA `ScaledObject` triggers on Kafka consumer lag.

## Validate with Kustomize
```bash
kubectl kustomize infra/k8s
```
