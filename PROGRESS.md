# Build Progress — AI Continuous Security Scanner

- [x] Build #1: WSL 3.0.5 + Ubuntu + Docker Desktop + GitHub remote + v3.0 ARCHITECTURE.md + FastAPI & Redis Compose stack (/healthz, /readyz, 9/9 pytest).
- [x] Build #2: PostgreSQL 15 + async SQLAlchemy 2.0 + Alembic 0001_initial_core_schema (organizations, members, domains, triggers, partial index, 20/20 pytest).
- [x] Build #3: Migration 0002_audit_logs + Tier-1 Guardrails (domain_validator, ssrf, dns_verify, redactor) + tenant-scoped repos + fail-closed RBAC + /api/v1/orgs/{org_id}/domains API (106/106 pytest, 0 warnings, mypy --strict 39 files).
- [x] Build #4: Supabase JWKS JWT verification + Migration 0003 (scan_jobs, assets, findings, finding_events, scan_reports, ai_triage_cache, public_instant_scans) + atomic Redis sliding-window rate limiter + passive 5-second /api/v1/public/instant-check endpoint (147/147 pytest, 0 warnings, mypy --strict 55 files).
- [ ] Build #5: Scan Orchestration API (/api/v1/orgs/{org_id}/scans) + isolated hardened workers/scanner Docker service (ARQ queue, UnifiedFinding + BaseScannerPlugin, passive_http_plugin, dns_hygiene_plugin, diff_engine, scorer, infra/mock-target).
