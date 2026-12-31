"""Idempotent local development seed script (ENV=development ONLY)."""

import argparse
import asyncio
import sys
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.db.session import create_db_engine
from app.models import Domain, Organization, OrganizationMember

DEV_USER_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")
DEMO_ORG_NAME = "Acme Security Demo"
DEMO_ORG_SLUG = "acme-security-demo"
DEMO_DOMAIN_HOST = "mock-target"
LAB_DOMAIN_HOST = "juice-shop"


async def _ensure_verified_domain(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    hostname: str,
    now: datetime,
    fill_char: str,
) -> Domain:
    domain = (
        await session.execute(
            select(Domain).where(
                Domain.organization_id == organization_id,
                Domain.hostname == hostname,
            )
        )
    ).scalar_one_or_none()
    if domain is None:
        domain = Domain(
            organization_id=organization_id,
            hostname=hostname,
            verification_token=f"secscan-verify={fill_char * 64}",
            is_verified=True,
            verified_at=now,
            verification_expires_at=now + timedelta(days=90),
            scan_cadence="weekly",
            next_scan_at=now + timedelta(days=7),
        )
        session.add(domain)
        await session.flush()
    elif (
        not domain.is_verified
        or domain.verification_expires_at is None
        or domain.verification_expires_at <= now
    ):
        domain.is_verified = True
        domain.verified_at = now
        domain.verification_expires_at = now + timedelta(days=90)
    return domain


async def seed_dev_workspace(
    *,
    with_lab: bool = False,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID | None]:
    """Idempotently seed demo org, owner member, mock-target, and optional juice-shop lab."""
    settings = get_settings()
    if settings.env != "development":
        raise RuntimeError(
            f"Refusing to run seed_dev outside ENV=development (current ENV={settings.env!r}).",
        )

    engine = create_db_engine(settings)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    now = datetime.now(UTC)

    try:
        async with session_factory() as session:
            org = (
                await session.execute(
                    select(Organization).where(Organization.slug == DEMO_ORG_SLUG)
                )
            ).scalar_one_or_none()
            if org is None:
                org = Organization(
                    name=DEMO_ORG_NAME,
                    slug=DEMO_ORG_SLUG,
                    plan_tier="pro",
                    report_language="en",
                    max_domains=10,
                    max_scans_per_month=300,
                )
                session.add(org)
                await session.flush()

            member = (
                await session.execute(
                    select(OrganizationMember).where(
                        OrganizationMember.organization_id == org.id,
                        OrganizationMember.user_id == DEV_USER_ID,
                    )
                )
            ).scalar_one_or_none()
            if member is None:
                member = OrganizationMember(
                    organization_id=org.id,
                    user_id=DEV_USER_ID,
                    role="owner",
                )
                session.add(member)

            mock_domain = await _ensure_verified_domain(
                session,
                organization_id=org.id,
                hostname=DEMO_DOMAIN_HOST,
                now=now,
                fill_char="0",
            )

            lab_domain_id: uuid.UUID | None = None
            if with_lab:
                lab_domain = await _ensure_verified_domain(
                    session,
                    organization_id=org.id,
                    hostname=LAB_DOMAIN_HOST,
                    now=now,
                    fill_char="1",
                )
                lab_domain_id = lab_domain.id

            await session.commit()
            return (org.id, DEV_USER_ID, mock_domain.id, lab_domain_id)
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Seed local SecScan development workspace.")
    parser.add_argument(
        "--with-lab",
        action="store_true",
        default=False,
        help="Also seed pre-verified 'juice-shop' local QA lab target (ENV=development only).",
    )
    args = parser.parse_args(argv)

    try:
        org_id, user_id, domain_id, lab_domain_id = asyncio.run(
            seed_dev_workspace(with_lab=bool(args.with_lab)),
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    print("============================================================")
    print(" SecScan Local Development Workspace Ready")
    print("============================================================")
    print(f" Organization Name : {DEMO_ORG_NAME} ({DEMO_ORG_SLUG})")
    print(f" Organization ID   : {org_id}")
    print(f" Dev X-User-ID     : {user_id} (role: owner)")
    print(f" Pre-Verified Host : {DEMO_DOMAIN_HOST} (domain_id: {domain_id})")
    if lab_domain_id is not None:
        print(f" Lab Target Host   : {LAB_DOMAIN_HOST} (domain_id: {lab_domain_id})")
        print(" Lab Browser URL   : http://localhost:3001")
    print(" Dashboard URL     : http://localhost:3000/dashboard")
    print(" Note              : Set JWT_DEV_BYPASS=true in .env to use X-User-ID locally.")
    print("============================================================")


if __name__ == "__main__":
    main()
