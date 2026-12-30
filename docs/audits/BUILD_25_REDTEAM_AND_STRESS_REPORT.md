# Build #25 — Deep Adversarial Red-Team, Multi-Tenant Isolation, Concurrency & Load Stress Audit Report

**Repository:** `/home/kali/projects/security-scanner`  
**Baseline Architecture:** `ARCHITECTURE.md` v4.0 (frozen; Implementation Guardrail enforced)  
**Scope:** Builds #1–#24 full-surface audit across FastAPI (`apps/api`), ARQ Scanner Worker (`workers/scanner`), GitHub Action (`actions/secscan-action`), Next.js 15 Frontend (`apps/web`), and PostgreSQL 15 Row-Level Security (`migrations 0001–0008`).  
**Verdict:** **PASS (Hardened)** — 5 real production security/scalability gaps were uncovered during the audit, fixed immediately in production code, and locked down with 28 permanent adversarial, concurrency, and stress regression tests.

---

## 1. Executive Verification Summary

| Verification Gate | Result | Exact Verified Count / Detail |
| :--- | :--- | :--- |
| **Total Automated Tests (`pytest`)** | **PASS** | **882 / 882** passed (`0` failures, `0` warnings) — up from 854 (+28 Build #25 tests) |
| **API Suite (`apps/api`)** | **PASS** | **398 / 398** passed (`49.42s`), including **19 / 19** dedicated API red-team tests |
| **Worker Suite (`workers/scanner`)** | **PASS** | **469 / 469** passed (`43.87s`), including **41 / 41** dedicated Worker red-team tests |
| **GitHub Action (`actions/secscan-action`)** | **PASS** | **15 / 15** passed (`0.15s`) |
| **Dedicated Red-Team Suite (`tests/redteam/`)** | **PASS** | **60 / 60** passed (`19` API + `41` Worker — up from `32` prior to Build #25) |
| **Strict Static Typing (`mypy --strict`)** | **PASS** | **173 / 173** source files (`125` API + `46` Worker + `1` Action + `1` Stress Probe), `0` errors |
| **Linting (`ruff check`)** | **PASS** | `0` warnings/errors across API, Worker, Action, and `infra/scripts/stress_probe.py` |
| **Database Migrations (`alembic check`)** | **PASS** | `0008_finding_risk_expiry (head)` — `No new upgrade operations detected.` (0 new migrations needed) |
| **Plugin & Localized Template Registry** | **PASS** | **8** registered default plugins, **41** localized (`en`/`ckb`/`ar`) templates, **0** duplicate IDs |
| **Frontend (`apps/web`, Next.js 15)** | **PASS** | `tsc --noEmit`, `next lint` (`0` warnings/errors), `next build` clean (`/` 4.87 kB, `/dashboard` 29.8 kB) |
| **3-Layer Boundary (`apps/api/app/api/`)** | **PASS** | `0` `sqlalchemy` imports under `apps/api/app/api/` |
| **PDF Containment (INV-09)** | **PASS** | `0` `\|safe` filters or `http(s)://` URLs in templates; `secscan_pdf_render_fetch_attempts_total 0` |
| **GitHub Push Protection Hygiene** | **PASS** | `PUSH_PROTECTION_CLEAN` across `apps/`, `workers/`, `actions/`, `infra/scripts/`, and `docs/` |
| **Live 6-Service Docker Stack** | **PASS** | All 6 containers healthy (`api`, `worker-scanner`, `postgres`, `redis`, `mock-target`, `web`); `/readyz` & UI `200 OK` |

---

## 2. Real Bugs & Hardening Fixes Resolved in Build #25

Per the Mandatory Find-and-Fix Rule, every genuine bug, missing control, or query bottleneck uncovered during adversarial inspection was fixed directly in production code and covered by permanent regression tests:

### Fix #1 — Missing `Idempotency-Key` Deduplication on Scan Trigger Routes (Concurrency / Double-Charge Risk)
- **Affected Files:**
  - `apps/api/app/api/v1/scans.py`
  - `apps/api/app/services/scan_service.py`
  - `apps/api/app/db/repositories/audit_repo.py`
- **Root Cause:** Although `CORSMiddleware` explicitly exposed and allowed the `Idempotency-Key` header, neither `POST /api/v1/orgs/{org_id}/scans` nor `POST /api/v1/orgs/{org_id}/domains/{domain_id}/scans` inspected or deduplicated `Idempotency-Key`. Five concurrent client retries with the same `Idempotency-Key` could create duplicate `scan_jobs` rows and enqueue duplicate ARQ jobs.
- **Production Fix:**
  - Added `find_scan_id_by_idempotency_key(...)` to `audit_repo.py` querying `audit_logs` (tenant-scoped under `organization_id` + GUC RLS) for `action = 'scan.triggered'` matching `metadata->>'idempotency_key'`.
  - Updated `ScanService.trigger_scan(...)` to check `Idempotency-Key` inside the existing `SELECT ... FOR UPDATE` organization row lock (guaranteeing atomic serialization across concurrent requests with zero DB schema migration), returning the existing `ScanJob` on exact `(organization_id, domain_id, key)` replay and raising RFC 7807 `409 Conflict` if a caller reuses the same key for a different domain.
  - Wired `Idempotency-Key` header extraction (trimmed, max 128 chars) in both scan trigger routes in `scans.py` and persisted `"idempotency_key"` in `scan.triggered` audit metadata.
- **Regression Test:** `apps/api/tests/redteam/test_redteam_concurrency.py::test_redteam_concurrent_scan_trigger_with_same_idempotency_key_creates_one_job`

### Fix #2 — CWE-1236 CSV Formula Injection Bypass via Leading Non-Space Whitespace
- **Affected File:** `apps/api/app/services/export_service.py`
- **Root Cause:** `sanitize_csv_cell()` stripped only ASCII spaces (`cleaned.lstrip(" ")`) before testing formula trigger prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`). Payloads prefixed with `\n=CMD(...)`, `\v=HYPERLINK(...)`, `\f+2+3`, or Unicode NBSP (`\u00a0=SUM(A1:A2)`) bypassed prefix detection and remained unquoted.
- **Production Fix:** Changed prefix inspection to `cleaned.lstrip()` so all ASCII and Unicode leading whitespace (`\n`, `\r`, `\t`, `\v`, `\f`, `\u00a0`, etc.) preceding a formula trigger character is neutralized with a leading single quote (`'`), while still stripping NUL (`\x00`) bytes.
- **Regression Tests:** `apps/api/tests/redteam/test_redteam_payloads_and_exports.py::test_redteam_sanitize_csv_cell_neutralizes_all_formula_vectors` (12-vector matrix) and `test_redteam_csv_export_neutralizes_hostile_finding_fields`.

### Fix #3 — CWE-1007 / Trojan Source Unicode BiDi Override Injection in PDF Reports
- **Affected File:** `workers/scanner/scanner_worker/reporting/sanitize.py`
- **Root Cause:** `strip_dangerous_text()` scrubbed ASCII control characters and secrets via `redact_text()`, but allowed Unicode Bidirectional override and isolate characters (`U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+061C`, `U+200E`, `U+200F`) to pass into WeasyPrint HTML across `en`, `ckb`, and `ar` executive PDFs — enabling Trojan Source visual spoofing (e.g., disguising malicious URLs/filenames in finding titles and evidence).
- **Production Fix:** Compiled `_BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]")` and stripped all BiDi control codepoints prior to `redact_text()` inside `strip_dangerous_text()`.
- **Regression Test:** `workers/scanner/tests/redteam/test_redteam_plugins_and_guardrails.py::test_redteam_pdf_blocks_xss_ssti_ssrf_and_strips_unicode_bidi_overrides[en|ckb|ar]`

### Fix #4 — INV-10 Oversized (`> 4 KiB`) `/.well-known/secscan-verify.txt` Body Bomb Fail-Closed Hardening
- **Affected Files:**
  - `apps/api/app/core/guardrails/http_verify.py`
  - `workers/scanner/scanner_worker/guardrails/http_verify.py`
- **Root Cause:** Both the API verifier (`HttpxWellKnownVerifier`) and Worker Phase-0 re-verifier (`HttpxWellKnownReverifier`) capped response reads at `4,096` bytes (`WELL_KNOWN_MAX_BYTES`), but discarded the truncation indicator. A hostile target serving a valid token followed by a 16 KiB+ stream bomb would previously match the first line of the truncated buffer and pass verification instead of failing closed.
- **Production Fix:** Propagated `(raw_bytes, truncated)` from `_read_capped_bytes` (API) and `read_capped_stream` (Worker) and immediately rejected any truncated response (`> 4,096` bytes) with `verified=False, reason="response_too_large"`, stopping the stream before reading past the cap. Updated existing 4 KiB cap unit tests (`test_wellknown_schedule_and_breaker.py` and `test_wellknown_worker_reverify.py`) to assert `response_too_large`.
- **Regression Tests:**
  - `apps/api/tests/redteam/test_redteam_payloads_and_exports.py::test_redteam_api_well_known_blocks_ssrf_redirects_html_and_16kib_bomb`
  - `workers/scanner/tests/redteam/test_redteam_plugins_and_guardrails.py::test_redteam_worker_well_known_blocks_ssrf_redirects_html_and_16kib_bomb`

### Fix #5 — Bounded `O(domains)` Window-Function Query for `GET /api/v1/orgs/{org_id}/overview`
- **Affected File:** `apps/api/app/db/repositories/overview_repo.py`
- **Root Cause:** During the Pillar 5 query-efficiency audit, `list_completed_scans_for_org()` fetched *all* historical completed `scan_jobs` rows for an organization before computing per-domain latest scores and 6-point sparklines in Python — causing unbounded memory/row growth on long-running accounts.
- **Production Fix:** Replaced the unbounded scan query with a PostgreSQL `ROW_NUMBER() OVER (PARTITION BY domain_id ORDER BY completed_at DESC NULLS LAST, created_at DESC, id DESC) <= 6` window subquery, bounding rows strictly to `<= 6 * num_domains` while preserving exact sparkline and leaderboard semantics.

---

## 3. Adversarial Red-Team Matrix (Pillars 1–4)

### Pillar 1 — Multi-Tenant GUC RLS, Cross-Tenant IDOR & RBAC (`apps/api/tests/redteam/test_redteam_multitenant_and_rbac.py`)

| Attack Vector | Target Surface | Expected Defense | Outcome |
| :--- | :--- | :--- | :--- |
| Cross-Tenant IDOR Matrix (Org A owner attacking Org B) | `overview`, `assets`, `trends`, `usage`, `settings` (GET/PATCH), `audit-logs`, `members` (GET/POST), `findings/export` (CSV/JSON) | Fail-closed `403`/`404`; zero data leakage | **PASS** |
| Cross-Tenant Resource-ID Smuggling (Org A path + Org B IDs) | `findings/bulk-triage` (mixed Org A + Org B IDs), `scans/{org_b_scan}/diff`, `scans/{org_b_scan}/report.sarif`, `domains/{org_b_domain}`, `notification-channels/{org_b_ch}/deliveries` | Atomic `404`; zero rows mutated in either Org A or Org B | **PASS** |
| Database-Level `NOBYPASSRLS` GUC Fail-Closed Audit | All 10 tenant-scoped tables (`domains`, `assets`, `scan_jobs`, `findings`, `finding_events`, `scan_reports`, `notification_channels`, `webhook_deliveries`, `api_keys`, `audit_logs`) | `0` rows returned without `app.current_org_id`; strict Org A isolation with GUC set; cross-tenant `INSERT` blocked by `WITH CHECK` policy | **PASS** |
| Human-Only Admin Boundary vs Max-Scope `X-API-Key` | `DELETE /orgs/{id}`, `GET/POST/DELETE /api-keys`, `PATCH /settings`, `GET /audit-logs`, `GET/POST/PATCH/DELETE /members`, `POST/DELETE /notification-channels` | All rejected (`401`/`403`) even when key holds every allowed machine scope | **PASS** |
| RBAC Escalation & Forged JWT Tampering | `viewer` -> write/admin routes (`403`), `admin` -> `owner` role promotion (`403`), last-owner demote/delete (`409`), forged `alg: none` JWT (`401`) | Strictly blocked at auth/service layer | **PASS** |

### Pillar 2 — Adversarial Payloads, Injection, SSRF & Exports (`apps/api/tests/redteam/test_redteam_payloads_and_exports.py`)

| Attack Vector | Target Surface | Expected Defense | Outcome |
| :--- | :--- | :--- | :--- |
| 12-Vector CWE-1236 Formula Injection Matrix | `sanitize_csv_cell()` + live `GET /findings/export?format=csv` | All `=`, `+`, `-`, `@`, `\t`, `\r`, leading-space/newline/NBSP triggers neutralized with leading `'`; `\x00` stripped | **PASS** |
| API `/.well-known/secscan-verify.txt` SSRF & Bomb Suite | `HttpxWellKnownVerifier` | `302` -> IMDS (`169.254.169.254`) blocked; cross-host redirect blocked; `text/html` spoof rejected; 16 KiB stream bomb aborted at <= 5 KiB with `response_too_large`; constant-time mismatch rejected | **PASS** |
| ILIKE Wildcard Injection & Malformed Cursor Fuzzing | `GET /assets?search=...`, `GET /audit-logs?cursor=...`, `GET /scans?cursor=...` | `%`, `_`, `' OR 1=1--`, `\` escaped cleanly (zero wildcard blowup); malformed/corrupt cursors return `422` (never `500`) | **PASS** |

### Pillar 3 — Worker Guardrails, Plugin Hostility & PDF BiDi/XSS (`workers/scanner/tests/redteam/test_redteam_plugins_and_guardrails.py`)

| Attack Vector | Target Surface | Expected Defense | Outcome |
| :--- | :--- | :--- | :--- |
| PDF XSS, SSTI, CSS `@import` SSRF & Trojan Source BiDi Overrides | `render_report_html()` + `compile_html_to_pdf()` across `en`, `ckb`, `ar` | `<script>` / `<img>` escaped; `{{ 7 * 7 }}` never evaluated (`>49<` absent); all Unicode BiDi control chars stripped; valid `%PDF-` bytes generated with `DenyAllURLFetcher.fetch_attempt_count == 0` | **PASS** |
| Worker Phase-0 `/.well-known` Parity | `HttpxWellKnownReverifier` | Identical fail-closed parity with API: SSRF redirect blocked, `text/html` rejected, 16 KiB bomb rejected (`response_too_large`), constant-time token check | **PASS** |
| Hostile JS Target Defense (INV-06 / INV-10) | `JsAnalyzerPlugin` | Third-party CDN `<script>` ignored; HTML soft-404 `.js.map` ignored; > 2 MiB JS body capped via `read_capped_stream`; synthetic secret tokens masked immediately in RAM (zero plaintext leakage in `raw_evidence`) | **PASS** |
| TLS Wildcard SAN & IDN Punycode SNI (ADR-007) | `TlsDeepAuditPlugin` | RFC 6125 wildcard matching rejects multi-level subdomain spoof (`a.b.example.com` vs `*.example.com`); IDN hostnames convert strictly to ASCII `str` SNI (never `bytes`) | **PASS** |
| Passive Subdomain Takeover Guarantee (INV-01) | `SubdomainTakeoverRiskPlugin` | Strictly passive `GET` only; healthy CNAME returns `0` false positives | **PASS** |
| Circular SPF Lookup DoS Defense (RFC 7208) | `EmailSecurityPlugin` | Cyclic `include:` loop terminates cleanly within the 10-lookup RFC 7208 cap without hanging or recursing infinitely | **PASS** |
| Adaptive WAF Tarpit & 429 Flood Defense (§7.3) | `AdaptiveWafRateLimiter` | Malicious `Retry-After: 86400` clamped to `<= 15s`; 5 consecutive `429` responses trip host-abort circuit breaker | **PASS** |

*Plus all 32 pre-existing Build #11 9-vector red-team tests (DNS rebinding, IMDS/IPv6-mapped bypass, command injection, 6 MiB body/gzip bomb, stdout zip bomb + PGID kill, prompt injection + immutable severity, secret redaction, PDF SSRF containment, and core RLS fail-closed) remain 100% green (`60 / 60` total red-team tests).*

### Pillar 4 — Concurrency & Race-Condition Red-Team

| Race Scenario | File & Test | Verified Invariant | Outcome |
| :--- | :--- | :--- | :--- |
| 5 Concurrent `POST /members` on 2-Seat Plan | `apps/api/tests/redteam/test_redteam_concurrency.py::test_redteam_concurrent_member_add_enforces_strict_seat_cap` | `organizations` `FOR UPDATE` lock serializes seat check; strictly `<= 2` members persisted (`1` created, `4` rejected `403`/`409`) | **PASS** |
| 5 Concurrent `POST /domains/{id}/scans` with Same `Idempotency-Key` | `apps/api/tests/redteam/test_redteam_concurrency.py::test_redteam_concurrent_scan_trigger_with_same_idempotency_key_creates_one_job` | All 5 requests return the exact same `scan_id`; strictly `1` `scan_jobs` row and `1` ARQ job enqueued | **PASS** |
| 5 Concurrent Scheduler Replicas on One Due Domain | `workers/scanner/tests/redteam/test_redteam_scheduler_races.py::test_redteam_5_concurrent_scheduler_replicas_dispatch_exactly_once` | Redis `SET NX EX 55` distributed lock + `FOR UPDATE SKIP LOCKED` guarantee strictly `1` `scan_jobs` row and `1` ARQ job across 5 simultaneous workers | **PASS** |

---

## 4. Live Local Stack Stress Probe & Resource Footprint (Pillar 5)

Executed via `infra/scripts/stress_probe.py` (clean under `ruff check` and `mypy --strict`) against the rebuilt 6-service Docker Compose stack (`http://127.0.0.1:8000`) across 8 representative live endpoints: `/healthz`, `/readyz`, `/metrics`, `/api/v1/orgs/{org_id}/overview`, `/domains`, `/scans`, `/domains/{domain_id}/assets`, and `/domains/{domain_id}/findings`.

### Load-Stress Summary (`120` Requests @ Concurrency `20`)

| Metric | Observed Value | Target / SLO |
| :--- | :--- | :--- |
| Total Requests | `120` (`concurrency = 20`) | `>= 100` |
| Wall Duration / Throughput | `1.12 s` (**`107.3 req/s`**) | Healthy local single-worker ASGI |
| HTTP Status Breakdown | **`2xx = 120` (`{200: 120}`), `4xx = 0`, `5xx = 0`** | `0` server errors (`5xx == 0`) |
| Latency `p50` | **`133.4 ms`** | `< 500 ms` |
| Latency `p95` | **`672.4 ms`** | `< 1,000 ms` |
| Latency `p99` | **`825.9 ms`** | `< 1,500 ms` |
| Latency `max` | **`831.2 ms`** | `< 2,000 ms` |

### 6-Container Resource Snapshot (`docker stats --no-stream`, Post-Stress & Post-Test)

| Container | CPU % | Memory Usage / Limit | Mem % | Net I/O |
| :--- | :---: | :---: | :---: | :---: |
| `security-scanner-worker-scanner-1` | `0.33%` | `106.6 MiB / 512 MiB` | `20.83%` | `909 kB / 1.11 MB` |
| `security-scanner-api-1` | `0.19%` | `87.04 MiB / 6.774 GiB` | `1.25%` | `4.3 MB / 5.22 MB` |
| `security-scanner-postgres-1` | `0.00%` | `57.68 MiB / 6.774 GiB` | `0.83%` | `34.4 MB / 30.9 MB` |
| `security-scanner-web-1` | `0.00%` | `30.75 MiB / 6.774 GiB` | `0.44%` | `24.1 kB / 97.6 kB` |
| `security-scanner-mock-target-1` | `0.02%` | `21.05 MiB / 6.774 GiB` | `0.30%` | `327 kB / 394 kB` |
| `security-scanner-redis-1` | `0.79%` | `13.74 MiB / 6.774 GiB` | `0.20%` | `3.96 MB / 1.42 MB` |
| **Total Stack Footprint** | — | **`~316.9 MiB`** | — | — |

### Query-Efficiency Audit Notes
- `apps/api/app/db/repositories/overview_repo.py`: Fixed unbounded historical scan load via `ROW_NUMBER() OVER (PARTITION BY domain_id ...)` window filter (`<= 6` scans/domain, Fix #5 above). All remaining overview aggregates (`domains`, `assets`, `findings`, `mttr`, `expiring_items`, `recent_scans`) execute as bounded single-pass SQL queries inside one GUC RLS transaction (zero N+1 loops).
- `apps/api/app/db/repositories/scan_repo.py`: Cursor-paginated queries (`list_scan_jobs`, `list_findings_for_scan`, `list_assets_for_domain`) use explicit `LIMIT` bounds and composite `(organization_id, ...)` indexes; zero N+1 patterns detected.
- PostgreSQL RLS Inventory: Confirmed all 10 tenant tables have `ENABLE ROW LEVEL SECURITY` and `tenant_isolation_<table>` policies across migrations `0004` (9 tables) and `0005` (`api_keys`), verified at SQL execution time under a `NOBYPASSRLS` role.

---

## 5. Deferred Pre-Launch Hardening Backlog (Per `ARCHITECTURE.md` v4.0 Guardrail)

The following infrastructure-level items are intentionally deferred to the dedicated Pre-Launch Hardening phase and remain tracked cleanly:

1. **`INV-08` Secret Management (SOPS / `age`):** Migrate staging/production secrets out of `.env` into SOPS-encrypted manifests with KMS/age key rotation.
2. **`INV-12` Supply-Chain Hardening:** Generate hash-pinned `requirements.lock` (`pip install --require-hashes`), pin Docker base images by immutable `@sha256:` digests, and publish CycloneDX SBOMs in CI.
3. **`ADR-015` Dedicated `dns-sidecar`:** Deploy the isolated egress DNS sidecar with strict response caching and anti-rebinding telemetry for production multi-node clusters.
4. **Live Production Auth & Object Storage E2E:** Run staging smoke tests against live Supabase JWKS (`RS256`/`ES256`, `JWT_DEV_BYPASS=false`) and Cloudflare R2 / S3 presigned PDF downloads (`INV-11` purge bucket sweep).
5. **Horizontal Scale & Connection Pooling:** Add PgBouncer transaction pooling and multi-worker `uvicorn` / ARQ autoscaling benchmarks once deployed to cloud staging.
