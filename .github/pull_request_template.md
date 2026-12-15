## Summary

<!-- Briefly describe what this PR changes and which phase it belongs to (e.g., Phase 1: Infra & schemas). -->

## Related ADR / Issue

<!-- Link any related issue or ADR in docs/DECISIONS.md (if applicable). -->

## Checklist

- [ ] Tests pass (`make test` / local test suite)
- [ ] No secrets, credentials, API keys, or real `.env` files committed (`gitleaks` / `detect-private-key` clean)
- [ ] Tenant isolation considered (`tenant_id` sourced from verified token/API key only, never request body)
- [ ] Documentation updated (`README.md`, service `README.md`, `docs/DECISIONS.md`, `.env.example` as applicable)
