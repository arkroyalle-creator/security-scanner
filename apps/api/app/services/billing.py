"""BillingProvider abstraction (§9.1, ADR-009), Plan Catalog, and Org Usage Service."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Literal, Protocol, runtime_checkable
from uuid import UUID

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import AuthContext
from app.db.repositories import org_repo
from app.db.session import get_db
from app.schemas.org import OrgUsageResponse, PlanEntitlementsResponse, PlanTier
from app.services.exceptions import OrganizationNotFoundError

SubscriptionState = Literal["active", "manual", "trialing", "past_due", "canceled"]


@dataclass(frozen=True)
class PlanEntitlements:
    """Canonical feature and quota entitlements per plan tier (ARCHITECTURE.md §9.1)."""

    plan_tier: PlanTier
    monthly_price_usd: int
    max_domains: int
    max_subdomains_per_domain: int
    max_scans_per_month: int
    max_seats: int
    active_nuclei_enabled: bool
    white_label_pdf: bool
    api_keys_enabled: bool
    notification_channels_allowed: tuple[str, ...]


PLAN_CATALOG: dict[PlanTier, PlanEntitlements] = {
    "free": PlanEntitlements(
        plan_tier="free",
        monthly_price_usd=0,
        max_domains=1,
        max_subdomains_per_domain=15,
        max_scans_per_month=4,
        max_seats=1,
        active_nuclei_enabled=False,
        white_label_pdf=False,
        api_keys_enabled=False,
        notification_channels_allowed=("email",),
    ),
    "starter": PlanEntitlements(
        plan_tier="starter",
        monthly_price_usd=49,
        max_domains=3,
        max_subdomains_per_domain=100,
        max_scans_per_month=12,
        max_seats=2,
        active_nuclei_enabled=True,
        white_label_pdf=False,
        api_keys_enabled=False,
        notification_channels_allowed=("email",),
    ),
    "pro": PlanEntitlements(
        plan_tier="pro",
        monthly_price_usd=99,
        max_domains=10,
        max_subdomains_per_domain=300,
        max_scans_per_month=60,
        max_seats=5,
        active_nuclei_enabled=True,
        white_label_pdf=False,
        api_keys_enabled=True,
        notification_channels_allowed=("email", "slack", "discord"),
    ),
    "agency": PlanEntitlements(
        plan_tier="agency",
        monthly_price_usd=199,
        max_domains=30,
        max_subdomains_per_domain=500,
        max_scans_per_month=300,
        max_seats=15,
        active_nuclei_enabled=True,
        white_label_pdf=True,
        api_keys_enabled=True,
        notification_channels_allowed=("email", "slack", "discord", "telegram", "webhook"),
    ),
}

PLAN_ALLOWED_CADENCES: dict[PlanTier, frozenset[str]] = {
    "free": frozenset({"manual"}),
    "starter": frozenset({"manual", "weekly"}),
    "pro": frozenset({"manual", "weekly"}),
    "agency": frozenset({"manual", "weekly", "daily"}),
}


@dataclass(frozen=True)
class CheckoutSessionResult:
    """Provider-agnostic checkout session result returned on plan upgrade requests."""

    provider: str
    target_tier: PlanTier
    checkout_url: str | None
    instructions: str


@dataclass(frozen=True)
class SubscriptionStatusResult:
    """Provider-agnostic subscription state for an organization."""

    provider: str
    organization_id: UUID
    plan_tier: PlanTier
    status: SubscriptionState
    external_customer_id: str | None


@runtime_checkable
class BillingProvider(Protocol):
    """Provider-agnostic billing abstraction supporting manual/Payoneer & Stripe/Paddle/Polar."""

    provider_name: str

    def get_entitlements(self, plan_tier: PlanTier) -> PlanEntitlements:
        """Return canonical quota and feature entitlements for plan_tier."""

    async def create_checkout_session(
        self,
        *,
        organization_id: UUID,
        target_tier: PlanTier,
        success_url: str,
        cancel_url: str,
    ) -> CheckoutSessionResult:
        """Initiate an upgrade session or return manual invoicing instructions."""

    async def get_subscription_status(
        self,
        *,
        organization_id: UUID,
        plan_tier: PlanTier,
        external_customer_id: str | None = None,
    ) -> SubscriptionStatusResult:
        """Return current subscription state for an organization."""


class ManualBillingProvider:
    """Stage-0 $0 launch billing provider (manual/Payoneer invoicing, zero external SDK)."""

    provider_name: str = "manual"

    def get_entitlements(self, plan_tier: PlanTier) -> PlanEntitlements:
        """Look up immutable plan entitlements from PLAN_CATALOG."""
        return PLAN_CATALOG[plan_tier]

    async def create_checkout_session(
        self,
        *,
        organization_id: UUID,
        target_tier: PlanTier,
        success_url: str,
        cancel_url: str,
    ) -> CheckoutSessionResult:
        """Return manual invoice instructions without calling external payment gateways."""
        _ = (success_url, cancel_url)
        entitlement = PLAN_CATALOG[target_tier]
        return CheckoutSessionResult(
            provider=self.provider_name,
            target_tier=target_tier,
            checkout_url=None,
            instructions=(
                f"Contact billing@secscan.ai referencing org {organization_id} to activate "
                f"the '{target_tier}' plan (${entitlement.monthly_price_usd}/month)."
            ),
        )

    async def get_subscription_status(
        self,
        *,
        organization_id: UUID,
        plan_tier: PlanTier,
        external_customer_id: str | None = None,
    ) -> SubscriptionStatusResult:
        """Return active manual subscription status."""
        return SubscriptionStatusResult(
            provider=self.provider_name,
            organization_id=organization_id,
            plan_tier=plan_tier,
            status="manual",
            external_customer_id=external_customer_id,
        )


def normalize_plan_tier(raw: str) -> PlanTier:
    """Coerce persisted plan_tier text into strict PlanTier literal (fail-safe to free)."""
    if raw == "starter":
        return "starter"
    if raw == "pro":
        return "pro"
    if raw == "agency":
        return "agency"
    return "free"


def get_billing_provider() -> BillingProvider:
    """FastAPI dependency returning the configured BillingProvider implementation."""
    return ManualBillingProvider()


class OrgUsageService:
    """Aggregates tenant usage counters and plan entitlements for GET /orgs/{org_id}/usage."""

    def __init__(self, session: AsyncSession, billing_provider: BillingProvider) -> None:
        self._session = session
        self._billing = billing_provider

    async def get_usage(self, auth: AuthContext) -> OrgUsageResponse:
        """Return live monthly usage counters alongside canonical plan entitlements."""
        org = await org_repo.get_org_settings(self._session, auth.organization_id)
        if org is None:
            raise OrganizationNotFoundError(f"Organization '{auth.organization_id}' not found.")

        now_utc = datetime.now(UTC)
        month_start = datetime(now_utc.year, now_utc.month, 1, tzinfo=UTC)
        domains_used, scans_used_this_month, active_api_keys = await org_repo.get_org_usage_counts(
            self._session,
            auth.organization_id,
            month_start=month_start,
        )

        tier = normalize_plan_tier(org.plan_tier)
        ent = self._billing.get_entitlements(tier)
        provider_name = org.billing_provider or self._billing.provider_name

        return OrgUsageResponse(
            organization_id=org.id,
            plan_tier=tier,
            billing_provider=provider_name,
            domains_used=domains_used,
            max_domains=org.max_domains,
            scans_used_this_month=scans_used_this_month,
            max_scans_per_month=org.max_scans_per_month,
            max_subdomains_per_domain=org.max_subdomains_per_domain,
            active_api_keys=active_api_keys,
            entitlements=PlanEntitlementsResponse(
                plan_tier=ent.plan_tier,
                monthly_price_usd=ent.monthly_price_usd,
                max_domains=ent.max_domains,
                max_subdomains_per_domain=ent.max_subdomains_per_domain,
                max_scans_per_month=ent.max_scans_per_month,
                max_seats=ent.max_seats,
                active_nuclei_enabled=ent.active_nuclei_enabled,
                white_label_pdf=ent.white_label_pdf,
                api_keys_enabled=ent.api_keys_enabled,
                notification_channels_allowed=list(ent.notification_channels_allowed),
            ),
        )


def get_org_usage_service(
    session: Annotated[AsyncSession, Depends(get_db)],
    billing_provider: Annotated[BillingProvider, Depends(get_billing_provider)],
) -> OrgUsageService:
    """FastAPI dependency assembling OrgUsageService (keeps api/v1 free of SQLAlchemy)."""
    return OrgUsageService(session=session, billing_provider=billing_provider)
