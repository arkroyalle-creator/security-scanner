"""Finding lifecycle diff engine: asset upsert, dedup, reopen, and safe auto-resolution."""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from scanner_worker.contracts import DiscoveredAsset, UnifiedFinding
from scanner_worker.db import assets_table, finding_events_table, findings_table
from scanner_worker.guardrails import redact_dict
from scanner_worker.scheduler import reopen_expired_risk_acceptances

_PRESERVED_ACTIVE_STATUSES = frozenset({"open", "acknowledged", "false_positive", "accepted_risk"})


async def persist_scan_results(
    session: AsyncSession,
    *,
    organization_id: UUID,
    domain_id: UUID,
    scan_job_id: UUID,
    assets: Sequence[DiscoveredAsset],
    findings: Sequence[UnifiedFinding],
    is_complete_scan: bool,
) -> dict[str, int]:
    """Reconcile discovered assets and findings into PostgreSQL and emit lifecycle events."""
    now = datetime.now(UTC)
    asset_id_by_value: dict[str, UUID] = {}
    assets_upserted = 0

    # 1. Upsert discovered assets by (organization_id, domain_id, asset_type, value)
    for asset in assets:
        insert_stmt = pg_insert(assets_table).values(
            id=uuid.uuid4(),
            organization_id=organization_id,
            domain_id=domain_id,
            asset_type=asset.asset_type,
            value=asset.value,
            ip_addresses=list(asset.ip_addresses),
            ports=list(asset.ports),
            tech_stack=list(asset.tech_stack),
            http_status=asset.http_status,
            page_title=asset.page_title,
            tls_issuer=asset.tls_issuer,
            tls_expires_at=asset.tls_expires_at,
            is_active=True,
            first_seen_at=now,
            last_seen_at=now,
        )
        upsert_stmt = insert_stmt.on_conflict_do_update(
            constraint="uq_assets_org_domain_type_value",
            set_={
                "ip_addresses": list(asset.ip_addresses),
                "ports": list(asset.ports),
                "tech_stack": list(asset.tech_stack),
                "http_status": func.coalesce(
                    insert_stmt.excluded.http_status,
                    assets_table.c.http_status,
                ),
                "page_title": func.coalesce(
                    insert_stmt.excluded.page_title,
                    assets_table.c.page_title,
                ),
                "tls_issuer": func.coalesce(
                    insert_stmt.excluded.tls_issuer,
                    assets_table.c.tls_issuer,
                ),
                "tls_expires_at": func.coalesce(
                    insert_stmt.excluded.tls_expires_at,
                    assets_table.c.tls_expires_at,
                ),
                "is_active": True,
                "last_seen_at": now,
            },
        ).returning(assets_table.c.id)
        asset_id: UUID = (await session.execute(upsert_stmt)).scalar_one()
        asset_id_by_value[asset.value.lower()] = asset_id
        assets_upserted += 1

    # 2. Deduplicate incoming findings by deterministic SHA-256 fingerprint
    incoming_by_fp: dict[str, UnifiedFinding] = {}
    for finding in findings:
        fp = finding.fingerprint()
        if fp not in incoming_by_fp:
            incoming_by_fp[fp] = finding

    # 2b. Reopen any expired risk acceptances on this domain before computing diffs
    reopened_expired_count = await reopen_expired_risk_acceptances(
        session,
        now=now,
        organization_id=organization_id,
        domain_id=domain_id,
        scan_job_id=scan_job_id,
    )

    # 3. Load existing findings for (organization_id, domain_id)
    existing_rows = (
        await session.execute(
            select(
                findings_table.c.id,
                findings_table.c.fingerprint,
                findings_table.c.status,
            ).where(
                findings_table.c.organization_id == organization_id,
                findings_table.c.domain_id == domain_id,
            )
        )
    ).all()
    existing_by_fp: dict[str, tuple[UUID, str]] = {
        str(row.fingerprint): (row.id, str(row.status)) for row in existing_rows
    }

    detected_count = 0
    reopened_count = reopened_expired_count
    persisting_count = 0
    resolved_count = 0

    for fp, finding in incoming_by_fp.items():
        redacted_evidence: dict[str, Any] = redact_dict(finding.evidence)
        matched_asset_id = asset_id_by_value.get(finding.asset_value.lower())

        if fp not in existing_by_fp:
            new_finding_id = uuid.uuid4()
            await session.execute(
                findings_table.insert().values(
                    id=new_finding_id,
                    organization_id=organization_id,
                    domain_id=domain_id,
                    asset_id=matched_asset_id,
                    first_scan_id=scan_job_id,
                    last_scan_id=scan_job_id,
                    fingerprint=fp,
                    normalized_target=finding.normalized_target,
                    plugin_id=finding.plugin_id,
                    title=finding.title,
                    severity=finding.severity,
                    status="open",
                    cvss_score=finding.cvss_score,
                    cwe_id=finding.cwe_id,
                    owasp_category=finding.owasp_category,
                    evidence=redacted_evidence,
                    remediation_summary=finding.remediation_summary,
                    first_seen_at=now,
                    last_seen_at=now,
                    resolved_at=None,
                )
            )
            await session.execute(
                finding_events_table.insert().values(
                    id=uuid.uuid4(),
                    organization_id=organization_id,
                    finding_id=new_finding_id,
                    scan_job_id=scan_job_id,
                    event_type="detected",
                    actor_user_id=None,
                    previous_status=None,
                    new_status="open",
                    note=f"Detected by {finding.plugin_id}",
                    created_at=now,
                )
            )
            detected_count += 1
            continue

        existing_id, existing_status = existing_by_fp[fp]
        if existing_status == "fixed":
            await session.execute(
                update(findings_table)
                .where(
                    findings_table.c.organization_id == organization_id,
                    findings_table.c.id == existing_id,
                )
                .values(
                    status="open",
                    resolved_at=None,
                    last_seen_at=now,
                    last_scan_id=scan_job_id,
                    asset_id=matched_asset_id,
                    normalized_target=finding.normalized_target,
                    evidence=redacted_evidence,
                )
            )
            await session.execute(
                finding_events_table.insert().values(
                    id=uuid.uuid4(),
                    organization_id=organization_id,
                    finding_id=existing_id,
                    scan_job_id=scan_job_id,
                    event_type="reopened",
                    actor_user_id=None,
                    previous_status="fixed",
                    new_status="open",
                    note=f"Re-detected by {finding.plugin_id}",
                    created_at=now,
                )
            )
            reopened_count += 1
        elif existing_status in _PRESERVED_ACTIVE_STATUSES:
            # Preserve human triage status (acknowledged / false_positive / accepted_risk / open).
            await session.execute(
                update(findings_table)
                .where(
                    findings_table.c.organization_id == organization_id,
                    findings_table.c.id == existing_id,
                )
                .values(
                    last_seen_at=now,
                    last_scan_id=scan_job_id,
                    asset_id=matched_asset_id,
                    normalized_target=finding.normalized_target,
                    evidence=redacted_evidence,
                )
            )
            persisting_count += 1

    # 4. Auto-resolve previously open findings ONLY when ALL plugins completed without error.
    if is_complete_scan:
        for fp, (existing_id, existing_status) in existing_by_fp.items():
            if existing_status == "open" and fp not in incoming_by_fp:
                await session.execute(
                    update(findings_table)
                    .where(
                        findings_table.c.organization_id == organization_id,
                        findings_table.c.id == existing_id,
                    )
                    .values(
                        status="fixed",
                        resolved_at=now,
                        last_scan_id=scan_job_id,
                    )
                )
                await session.execute(
                    finding_events_table.insert().values(
                        id=uuid.uuid4(),
                        organization_id=organization_id,
                        finding_id=existing_id,
                        scan_job_id=scan_job_id,
                        event_type="resolved",
                        actor_user_id=None,
                        previous_status="open",
                        new_status="fixed",
                        note="No longer detected on complete scan",
                        created_at=now,
                    )
                )
                resolved_count += 1

    await session.flush()
    return {
        "assets_upserted": assets_upserted,
        "detected": detected_count,
        "reopened": reopened_count,
        "persisting": persisting_count,
        "resolved": resolved_count,
    }
