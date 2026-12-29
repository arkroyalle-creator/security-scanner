# Build Progress — AI Continuous Security Scanner

- [x] Build #1: WSL 3.0.5 + Ubuntu + Docker Desktop + GitHub remote + FastAPI & Redis Compose stack (/healthz, /readyz, 9/9 pytest).
- [x] Build #2: PostgreSQL 15 + async SQLAlchemy 2.0 + Alembic 0001_initial_core_schema (20/20 pytest).
- [x] Build #3: Migration 0002_audit_logs + Tier-1 Guardrails + tenant-scoped repos + fail-closed RBAC + Domain Verification API v1 (106/106 pytest).
- [x] Build #4: Supabase JWKS JWT verification + Migration 0003 (7 scanning/findings tables) + atomic Redis sliding-window rate limiter + /api/v1/public/instant-check (147/147 pytest).
- [x] Build #5: Scan Orchestration API (/api/v1/orgs/{org_id}/scans) + hardened isolated workers/scanner Docker service + plugins + scorer + diff_engine + infra/mock-target (189/189 pytest).
- [x] Build #6: ARCHITECTURE.md v4.0 + Evidence-Anchored AI Triage Engine (OllamaProvider + GeminiProvider + two-tier semantic cache + anti-hallucination validator + 14 fallback templates) + Findings Triage & Timeline API (238/238 pytest).
- [x] Build #7: Migration 0004 (GUC RLS across 9 tenant tables, normalized_target, notification_channels, webhook_deliveries) + urlnorm.py + WeasyPrint PDF engine with DenyAllURLFetcher (INV-09, EN/AR/CKB RTL) + AES-256-GCM & HMAC-SHA256 SSRF-safe Notifier + Reports/Channels APIs + Red-Team Suite (283/283 pytest).
- [x] Build #8: Strict API CORS + Next.js 15 App Router Frontend (apps/web on port 3000): Free 5-Second Security Checker + Bilingual EN/CKB RTL + Client Security Dashboard (Domains, Scans & PDF Download, Findings + AI Triage Drawer, Notification Channels) — 203 API + 82 worker = 285/285 pytest, tsc/eslint/next build clean.
- [ ] Build #9: Frontend URL auto-clean UX + Local Dev Seed Script (1-click Dashboard testing) + ARQ Cron Scheduler & Stale-Job Reaper + Org Purge Pipeline (INV-11) + Scoped API Keys + GitHub Actions CI.
