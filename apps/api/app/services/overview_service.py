"""Executive Security Posture Overview aggregation service (MTTR, 14-day action center)."""

import math
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import overview_repo
from app.db.session import get_db
from app.models.scan_job import ScanJob
from app.schemas.overview import (
    DomainPostureItem,
    ExpiringAlertItem,
    ExpiringUrgency,
    MttrMetrics,
    OrgOverviewResponse,
    PostureSummary,
    RecentScanItem,
)

_MTTR_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")
_EXPIRY_LOOKAHEAD_DAYS = 14
_EXPIRY_LOOKBACK_DAYS = 7
_MAX_EXPIRING_ITEMS = 25
_MAX_DOMAIN_LEADERBOARD = 50


def _score_to_grade(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 60.0:
        return "D"
    return "F"


def _compute_days_remaining(expires_at: datetime, now_utc: datetime) -> int:
    exp_utc = (
        expires_at.replace(tzinfo=UTC)
        if expires_at.tzinfo is None
        else expires_at.astimezone(UTC)
    )
    return math.floor((exp_utc - now_utc).total_seconds() / 86400.0)


def _compute_urgency(days_remaining: int) -> ExpiringUrgency:
    return "critical" if days_remaining <= 3 else "warning"


class OverviewService:
    """Computes tenant-scoped CISO posture KPIs, MTTR, expiry alerts, leaderboard, and activity."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_org_overview(
        self,
        auth: AuthContext,
        *,
        now: datetime | None = None,
    ) -> OrgOverviewResponse:
        """Aggregate all executive overview metrics for auth.organization_id under GUC RLS."""
        org_id = auth.organization_id
        now_utc = now.astimezone(UTC) if now is not None else datetime.now(UTC)
        window_start = now_utc - timedelta(days=_EXPIRY_LOOKBACK_DAYS)
        window_end = now_utc + timedelta(days=_EXPIRY_LOOKAHEAD_DAYS)

        domains = await overview_repo.list_org_domains(self._session, org_id)
        active_assets = await overview_repo.count_active_assets(self._session, org_id)
        finding_counts = await overview_repo.list_finding_status_and_severity_counts(
            self._session,
            org_id,
        )
        resolved_timestamps = await overview_repo.list_resolved_finding_timestamps(
            self._session,
            org_id,
        )
        expiring_tls = await overview_repo.list_expiring_tls_assets(
            self._session,
            org_id,
            window_start=window_start,
            window_end=window_end,
        )
        expiring_risks = await overview_repo.list_expiring_risk_acceptances(
            self._session,
            org_id,
            window_start=window_start,
            window_end=window_end,
        )
        completed_scans = await overview_repo.list_completed_scans_for_org(self._session, org_id)
        recent_scan_rows = await overview_repo.list_recent_scans(self._session, org_id, limit=5)

        # Map completed scans per domain (newest-first) for latest score, last_scan_at, and deltas
        completed_by_domain: dict[UUID, list[ScanJob]] = defaultdict(list)
        for scan in completed_scans:
            completed_by_domain[scan.domain_id].append(scan)

        scan_delta_by_id: dict[UUID, int | None] = {}
        latest_completed_score_by_domain: dict[UUID, int | None] = {}
        latest_completed_at_by_domain: dict[UUID, datetime | None] = {}
        for dom_id, dom_scans in completed_by_domain.items():
            latest_completed_score_by_domain[dom_id] = dom_scans[0].score
            latest_completed_at_by_domain[dom_id] = dom_scans[0].completed_at
            for idx, job in enumerate(dom_scans):
                prev_score = dom_scans[idx + 1].score if idx + 1 < len(dom_scans) else None
                if job.score is not None and prev_score is not None:
                    scan_delta_by_id[job.id] = job.score - prev_score
                else:
                    scan_delta_by_id[job.id] = None

        # Aggregate finding severity counts (org-wide + per-domain)
        open_sev_totals: dict[str, int] = defaultdict(int)
        accepted_risk_count = 0
        false_positive_count = 0
        domain_open_crit: dict[UUID, int] = defaultdict(int)
        domain_open_high: dict[UUID, int] = defaultdict(int)
        domain_open_total: dict[UUID, int] = defaultdict(int)

        for dom_id, f_status, severity, cnt in finding_counts:
            if f_status == "open":
                open_sev_totals[severity] += cnt
                domain_open_total[dom_id] += cnt
                if severity == "critical":
                    domain_open_crit[dom_id] += cnt
                elif severity == "high":
                    domain_open_high[dom_id] += cnt
            elif f_status == "accepted_risk":
                accepted_risk_count += cnt
            elif f_status == "false_positive":
                false_positive_count += cnt

        # Compute Posture Summary (average score across verified domains with a score)
        verified_scores: list[int] = []
        verified_domains_count = 0
        domain_hostname_by_id: dict[UUID, str] = {}
        domain_items: list[DomainPostureItem] = []

        for dom in domains:
            domain_hostname_by_id[dom.id] = dom.hostname
            effective_score = (
                dom.last_security_score
                if dom.last_security_score is not None
                else latest_completed_score_by_domain.get(dom.id)
            )
            if dom.is_verified:
                verified_domains_count += 1
                if effective_score is not None:
                    verified_scores.append(effective_score)

            domain_items.append(
                DomainPostureItem(
                    domain_id=dom.id,
                    hostname=dom.hostname,
                    is_verified=dom.is_verified,
                    last_security_score=effective_score,
                    open_critical=domain_open_crit[dom.id],
                    open_high=domain_open_high[dom.id],
                    open_total=domain_open_total[dom.id],
                    last_scan_at=latest_completed_at_by_domain.get(dom.id),
                    next_scan_at=dom.next_scan_at,
                )
            )

        # Sort domains worst-score-first (None last)
        domain_items.sort(
            key=lambda item: (
                item.last_security_score is None,
                item.last_security_score if item.last_security_score is not None else 0,
                item.hostname,
            )
        )
        domain_items = domain_items[:_MAX_DOMAIN_LEADERBOARD]

        avg_score: float | None = (
            round(sum(verified_scores) / len(verified_scores), 1)
            if verified_scores
            else None
        )
        total_open_findings = sum(open_sev_totals.values())
        posture = PostureSummary(
            average_security_score=avg_score,
            grade=_score_to_grade(avg_score),
            total_domains=len(domains),
            verified_domains=verified_domains_count,
            active_assets=active_assets,
            open_critical=open_sev_totals["critical"],
            open_high=open_sev_totals["high"],
            open_medium=open_sev_totals["medium"],
            open_low=open_sev_totals["low"],
            open_info=open_sev_totals["info"],
            total_open_findings=total_open_findings,
            accepted_risk_count=accepted_risk_count,
            false_positive_count=false_positive_count,
        )

        # Compute MTTR metrics from resolved_at - first_seen_at
        all_hours: list[float] = []
        hours_by_sev: dict[str, list[float]] = {sev: [] for sev in _MTTR_SEVERITIES}
        for severity, first_seen_at, resolved_at in resolved_timestamps:
            start_utc = (
                first_seen_at.replace(tzinfo=UTC)
                if first_seen_at.tzinfo is None
                else first_seen_at.astimezone(UTC)
            )
            end_utc = (
                resolved_at.replace(tzinfo=UTC)
                if resolved_at.tzinfo is None
                else resolved_at.astimezone(UTC)
            )
            hours = max(0.0, (end_utc - start_utc).total_seconds() / 3600.0)
            all_hours.append(hours)
            if severity in hours_by_sev:
                hours_by_sev[severity].append(hours)

        mttr = MttrMetrics(
            resolved_count=len(all_hours),
            mttr_hours=round(sum(all_hours) / len(all_hours), 1) if all_hours else None,
            mttr_by_severity={
                sev: (round(sum(vals) / len(vals), 1) if vals else None)
                for sev, vals in hours_by_sev.items()
            },
        )

        # Assemble 14-day Expiring-Soon Action Center (TLS + domain verification + risk acceptance)
        expiring_items: list[ExpiringAlertItem] = []

        for asset_id, asset_val, tls_exp in expiring_tls:
            days_left = _compute_days_remaining(tls_exp, now_utc)
            expiring_items.append(
                ExpiringAlertItem(
                    category="tls_certificate",
                    resource_id=asset_id,
                    label=asset_val,
                    expires_at=tls_exp,
                    days_remaining=days_left,
                    urgency=_compute_urgency(days_left),
                )
            )

        for dom in domains:
            if not dom.is_verified or dom.verification_expires_at is None:
                continue
            ver_exp = (
                dom.verification_expires_at.replace(tzinfo=UTC)
                if dom.verification_expires_at.tzinfo is None
                else dom.verification_expires_at.astimezone(UTC)
            )
            if window_start <= ver_exp <= window_end:
                days_left = _compute_days_remaining(ver_exp, now_utc)
                expiring_items.append(
                    ExpiringAlertItem(
                        category="domain_verification",
                        resource_id=dom.id,
                        label=dom.hostname,
                        expires_at=dom.verification_expires_at,
                        days_remaining=days_left,
                        urgency=_compute_urgency(days_left),
                    )
                )

        for finding_id, finding_title, risk_exp in expiring_risks:
            days_left = _compute_days_remaining(risk_exp, now_utc)
            expiring_items.append(
                ExpiringAlertItem(
                    category="risk_acceptance",
                    resource_id=finding_id,
                    label=finding_title,
                    expires_at=risk_exp,
                    days_remaining=days_left,
                    urgency=_compute_urgency(days_left),
                )
            )

        expiring_items.sort(key=lambda item: (item.expires_at, item.label))
        expiring_items = expiring_items[:_MAX_EXPIRING_ITEMS]

        # Build Recent Scan Activity (last 5)
        recent_scans = [
            RecentScanItem(
                scan_id=job.id,
                domain_id=job.domain_id,
                hostname=domain_hostname_by_id.get(job.domain_id, str(job.domain_id)),
                status=job.status,
                trigger_type=job.trigger_type,
                security_score=job.score,
                score_delta=scan_delta_by_id.get(job.id),
                created_at=job.created_at,
                completed_at=job.completed_at,
            )
            for job in recent_scan_rows
        ]

        return OrgOverviewResponse(
            organization_id=org_id,
            generated_at=now_utc,
            posture=posture,
            mttr=mttr,
            expiring_soon=expiring_items,
            domains=domain_items,
            recent_scans=recent_scans,
        )


def get_overview_service(
    session: Annotated[AsyncSession, Depends(get_db)],
) -> OverviewService:
    """FastAPI dependency assembling OverviewService (keeps api/v1 free of SQLAlchemy)."""
    return OverviewService(session=session)
