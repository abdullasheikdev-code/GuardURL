# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

If you discover a security issue in GuardURL (including authentication/RBAC bypasses, tenant isolation flaws, API key leakage, sandbox escape vectors, SSRF, or secret exposure):

1. Use GitHub Private Vulnerability Reporting on this repository (Security tab -> Report a vulnerability), or email the maintainers at `security@guardurl.example` (replace with the active maintainer security alias before public deployment).
2. Include:
   - Affected service or component (e.g., `control-plane`, `sandbox-service`, `inference-service`)
   - Step-by-step reproduction instructions or proof of concept
   - Impact assessment (especially cross-tenant impact or credential exposure)
3. We aim to acknowledge reports within 48 hours and provide a remediation plan or status update within 7 days.

## Scope Notes

- Sample malicious/phishing URLs evaluated inside isolated `sandbox-service` containers or test datasets are expected test artifacts; however, **egress bypasses or container escapes from `sandbox-service` are high-severity in-scope vulnerabilities**.
- Never commit real credentials, tokens, or live PII when submitting issues or test fixtures.
