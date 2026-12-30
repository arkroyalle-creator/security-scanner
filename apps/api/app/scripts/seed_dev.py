"""Idempotent local development seed script (ENV=development ONLY)."""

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


async def seed_dev_workspace() -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """Idempotently seed demo org, owner member, and pre-verified mock-target domain."""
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

            domain = (
                await session.execute(
                    select(Domain).where(
                        Domain.organization_id == org.id,
                        Domain.hostname == DEMO_DOMAIN_HOST,
                    )
                )
            ).scalar_one_or_none()
            if domain is None:
                domain = Domain(
                    organization_id=org.id,
                    hostname=DEMO_DOMAIN_HOST,
                    verification_token=f"secscan-verify={'0' * 64}",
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

            await session.commit()
            return (org.id, DEV_USER_ID, domain.id)
    finally:
        await engine.dispose()


def main() -> None:
    try:
        org_id, user_id, domain_id = asyncio.run(seed_dev_workspace())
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
    print(" Dashboard URL     : http://localhost:3000/dashboard")
    print(" Note              : Set JWT_DEV_BYPASS=true in .env to use X-User-ID locally.")
    print("============================================================")


if __name__ == "__main__":
    main()
