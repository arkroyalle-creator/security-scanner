"""Red-Team Vector 7: Secret-leak redaction-at-edge across redactor and plugins (§5.5 / INV-06)."""

import json
import uuid
from collections.abc import Mapping

from scanner_worker.contracts import PluginContext
from scanner_worker.guardrails import redact_dict, redact_text
from scanner_worker.plugins.api_security_plugin import ApiProbeResponse, ApiSecurityPlugin


class _LeakyEnvProbeClient:
    """Serves a synthetic /.env containing concatenated test secrets."""

    def __init__(self, env_body: bytes, secret_header: str) -> None:
        self._env_body = env_body
        self._secret_header = secret_header

    async def get(
        self,
        *,
        url: str,
        hostname: str,
        ip_address: str,
        extra_headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 8.0,
    ) -> ApiProbeResponse:
        if url.endswith("/.env"):
            return ApiProbeResponse(
                status_code=200,
                headers=(
                    ("Content-Type", "text/plain"),
                    ("X-Debug-Auth", self._secret_header),
                ),
                body=self._env_body,
                truncated=False,
                url=url,
            )
        return ApiProbeResponse(
            status_code=404,
            headers=(),
            body=b"not found",
            truncated=False,
            url=url,
        )


async def test_vector_07_redactor_and_plugin_strip_all_secrets_and_entropy() -> None:
    """Zero raw Stripe/AWS/GitHub/JWT/DSN/high-entropy secrets may survive into evidence."""
    # Construct all synthetic tokens via concatenation (PUSH_PROTECTION_CLEAN).
    syn_stripe = "sk_" + "live_" + "9876543210aBcDeFgHiJkLmN"
    syn_aws = "AK" + "IA" + "0123456789ABCDEF"
    syn_github = "gh" + "p_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234"
    syn_jwt = (
        "eyJ" + "hbGciOiJIUzI1NiJ9."
        + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0."
        + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    syn_dsn = "postgresql" + "://dbadmin:SuperSecretPass99@db.internal:5432/prod"
    syn_entropy = "a9Z!kL2#mN8$pQ4%rS7^tU1&vW5*xY3@"

    combined_text = (
        f"stripe={syn_stripe} aws={syn_aws} gh={syn_github} "
        f"jwt={syn_jwt} dsn={syn_dsn} rand={syn_entropy}"
    )
    redacted = redact_text(combined_text, max_length=2000)

    for raw_secret in (syn_stripe, syn_aws, syn_github, syn_jwt, syn_dsn, syn_entropy):
        assert raw_secret not in redacted

    assert "[REDACTED_STRIPE_KEY]" in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED_JWT]" in redacted
    assert "[REDACTED_DB_URL]" in redacted
    assert "[REDACTED_HIGH_ENTROPY]" in redacted

    redacted_map = redact_dict({
        "auth": f"Bearer {syn_jwt}",
        "dsn": syn_dsn,
        "entropy": syn_entropy,
    })
    serialized_map = json.dumps(redacted_map)
    for raw_secret in (syn_jwt, syn_dsn, syn_entropy):
        assert raw_secret not in serialized_map

    # Feed full synthetic .env through ApiSecurityPlugin -> ONLY variable names survive.
    env_body = (
        f"STRIPE_SECRET={syn_stripe}\n"
        f"AWS_ACCESS_KEY_ID={syn_aws}\n"
        f"GITHUB_TOKEN={syn_github}\n"
        f"DATABASE_URL={syn_dsn}\n"
        f"INTERNAL_MASTER_KEY={syn_entropy}\n"
    ).encode()

    plugin = ApiSecurityPlugin(
        client=_LeakyEnvProbeClient(env_body=env_body, secret_header=f"Bearer {syn_jwt}"),
    )
    ctx = PluginContext(
        scan_job_id=uuid.uuid4(),
        organization_id=uuid.uuid4(),
        domain_id=uuid.uuid4(),
        hostname="leaky.public-target.com",
        resolved_ips=("93.184.216.34",),
        scheme="https",
        port=443,
    )

    result = await plugin.run(ctx)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.check_id == "exposed_env_file"

    evidence_dump = json.dumps(finding.evidence)
    for raw_secret in (syn_stripe, syn_aws, syn_github, syn_jwt, syn_dsn, syn_entropy):
        assert raw_secret not in evidence_dump
    assert "DATABASE_URL=[REDACTED]" in evidence_dump
    assert "INTERNAL_MASTER_KEY=[REDACTED]" in evidence_dump
