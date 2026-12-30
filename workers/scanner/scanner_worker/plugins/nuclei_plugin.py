"""Curated non-destructive Nuclei plugin wrapper & safe JSONL parser (INV-06 / INV-07 / §5.3)."""

import json
import shutil
import time
from collections.abc import Awaitable, Callable, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

import yaml

from scanner_worker.contracts import (
    BaseScannerPlugin,
    ExecutionPhase,
    PluginContext,
    PluginResult,
    Severity,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    InvalidHostnameError,
    SSRFBlockedError,
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    is_dev_mock_host,
    normalize_and_validate_hostname,
    redact_dict,
    redact_text,
    run_safe_subprocess,
    validate_ip,
)
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

FORBIDDEN_NUCLEI_TAGS: frozenset[str] = frozenset({
    "dos",
    "fuzz",
    "intrusive",
    "brute-force",
    "sqli",
    "rce",
    "xss",
    "lfi",
    "ssrf",
    "takeover-active",
})
MAX_SAFE_RATE_LIMIT = 15
MAX_SAFE_RESPONSE_SIZE = 2_097_152
MAX_NUCLEI_TIMEOUT_SECONDS = 180.0
MAX_NUCLEI_OUTPUT_BYTES = 10_485_760

_ALLOWED_SEVERITIES: dict[str, Severity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
_DEFAULT_CONTAINER_CONFIG = Path("/etc/secscan/nuclei-allowlist/safe-config.yaml")
_DEFAULT_REPO_CONFIG = (
    Path(__file__).resolve().parents[4] / "infra" / "nuclei-allowlist" / "safe-config.yaml"
)

SubprocessRunnerFn = Callable[[Sequence[str], float, int], Awaitable[SubprocessResult]]


def resolve_default_nuclei_config() -> Path:
    """Resolve the canonical safe-config.yaml path in container or repository checkout."""
    if _DEFAULT_CONTAINER_CONFIG.is_file():
        return _DEFAULT_CONTAINER_CONFIG
    return _DEFAULT_REPO_CONFIG


def _normalize_str_list(raw: Any) -> list[str]:
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _normalize_tag_set(raw: Any) -> set[str]:
    return {item.lower() for item in _normalize_str_list(raw)}


def validate_safe_nuclei_config(config_path: Path) -> dict[str, Any]:
    """Parse and fail-closed validate a Nuclei safe-config.yaml against §5.3 guardrails.

    Raises ValueError if the file is missing, invalid YAML, allows any forbidden tag,
    omits any forbidden tag from exclude-tags, enables redirect following, or exceeds
    the strict rate-limit (<= 15) or max-response-size (<= 2 MiB) ceilings.
    """
    if not config_path.is_file():
        raise ValueError(f"Nuclei safe config file does not exist: {config_path}")

    try:
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Failed to parse Nuclei safe config YAML: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ValueError("Nuclei safe config must be a YAML mapping.")

    tags = _normalize_tag_set(loaded.get("tags"))
    exclude_tags = _normalize_tag_set(loaded.get("exclude-tags"))

    if not tags:
        raise ValueError("Nuclei safe config must define a non-empty allowlist in 'tags'.")

    forbidden_in_tags = sorted(tags & FORBIDDEN_NUCLEI_TAGS)
    if forbidden_in_tags:
        raise ValueError(
            f"Nuclei safe config allows forbidden intrusive tag(s): {', '.join(forbidden_in_tags)}",
        )

    missing_exclusions = sorted(FORBIDDEN_NUCLEI_TAGS - exclude_tags)
    if missing_exclusions:
        raise ValueError(
            "Nuclei safe config missing required exclude-tags: "
            f"{', '.join(missing_exclusions)}",
        )

    if loaded.get("follow-redirects") is not False:
        raise ValueError("Nuclei safe config must explicitly set 'follow-redirects: false'.")

    rate_limit = loaded.get("rate-limit")
    if isinstance(rate_limit, bool) or not isinstance(rate_limit, int):
        raise ValueError("Nuclei safe config must set an integer 'rate-limit'.")
    if rate_limit <= 0 or rate_limit > MAX_SAFE_RATE_LIMIT:
        raise ValueError(
            f"Nuclei safe config 'rate-limit' ({rate_limit}) exceeds ceiling {MAX_SAFE_RATE_LIMIT}."
        )

    max_response_size = loaded.get("max-response-size")
    if isinstance(max_response_size, bool) or not isinstance(max_response_size, int):
        raise ValueError("Nuclei safe config must set an integer 'max-response-size'.")
    if max_response_size <= 0 or max_response_size > MAX_SAFE_RESPONSE_SIZE:
        raise ValueError(
            f"Nuclei safe config 'max-response-size' ({max_response_size}) "
            f"exceeds ceiling {MAX_SAFE_RESPONSE_SIZE}."
        )

    return loaded


def _format_target_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def parse_nuclei_jsonl(raw_bytes: bytes, *, asset_value: str) -> list[UnifiedFinding]:
    """Parse newline-delimited Nuclei JSONL safely with INV-06 redaction & deduplication."""
    findings: list[UnifiedFinding] = []
    seen_keys: set[tuple[str, str]] = set()
    text = raw_bytes.decode("utf-8", errors="replace")

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        template_id = redact_text(str(obj.get("template-id") or "unknown-template"), max_length=120)
        raw_info = obj.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        raw_name = str(info.get("name") or template_id)
        title = redact_text(raw_name, max_length=240)

        raw_sev = str(info.get("severity") or "info").strip().lower()
        severity: Severity = _ALLOWED_SEVERITIES.get(raw_sev, "info")

        raw_classification = info.get("classification")
        classification: dict[str, Any] = (
            raw_classification if isinstance(raw_classification, dict) else {}
        )
        cve_ids = _normalize_str_list(classification.get("cve-id"))
        cwe_ids = _normalize_str_list(classification.get("cwe-id"))
        cwe_id = redact_text(cwe_ids[0], max_length=40) if cwe_ids else None

        cvss_score: Decimal | None = None
        raw_cvss = classification.get("cvss-score")
        if not isinstance(raw_cvss, bool) and isinstance(raw_cvss, int | float):
            clamped = max(0.0, min(10.0, float(raw_cvss)))
            cvss_score = Decimal(f"{clamped:.1f}")

        matched_at = redact_text(
            str(obj.get("matched-at") or obj.get("host") or asset_value),
            max_length=500,
        )
        matcher_name = (
            redact_text(str(obj["matcher-name"]), max_length=120)
            if obj.get("matcher-name") is not None
            else None
        )
        extracted = [
            redact_text(item, max_length=200)
            for item in _normalize_str_list(obj.get("extracted-results"))[:10]
        ]

        raw_remediation = str(
            info.get("remediation")
            or info.get("description")
            or f"Review finding '{title}' ({template_id}) and apply vendor hardening.",
        )

        # INV-06: Deliberately omit curl-command, request, and raw response payloads.
        evidence: dict[str, Any] = {
            "template_id": template_id,
            "matched_at": matched_at,
        }
        if matcher_name:
            evidence["matcher_name"] = matcher_name
        if cve_ids:
            evidence["cve_ids"] = cve_ids
        if extracted:
            evidence["extracted_results"] = extracted

        finding = UnifiedFinding(
            plugin_id="nuclei_safe",
            check_id=template_id,
            asset_value=asset_value,
            location=matched_at,
            title=title,
            severity=severity,
            cvss_score=cvss_score,
            cwe_id=cwe_id,
            owasp_category=None,
            evidence=redact_dict(evidence),
            remediation_summary=redact_text(raw_remediation, max_length=500),
        )

        dedup_key = (finding.rule_id, finding.normalized_target)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        findings.append(finding)

    return findings


class NucleiSafePlugin(BaseScannerPlugin):
    """Curated non-destructive Nuclei runner enforcing safe-config.yaml and PGID limits."""

    plugin_id = "nuclei_safe"
    version = "1.1.0"
    execution_phase: ExecutionPhase = "scan"
    requires_verified_domain = True
    timeout_seconds = MAX_NUCLEI_TIMEOUT_SECONDS

    def __init__(
        self,
        *,
        binary: str = "nuclei",
        config_path: Path | None = None,
        runner: SubprocessRunnerFn | None = None,
        enabled: bool = True,
    ) -> None:
        self._binary = binary
        self._config_path = (
            config_path if config_path is not None else resolve_default_nuclei_config()
        )
        self._runner = runner
        self._enabled = enabled

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()

        if not self._enabled:
            logger.info("nuclei_plugin_disabled_skipping")
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
                status="skipped",
            )

        resolved_binary = shutil.which(self._binary) if self._runner is None else self._binary
        if not resolved_binary:
            logger.info("nuclei_binary_not_installed_skipping", binary=self._binary)
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=None,
                status="skipped_binary_unavailable",
            )

        # Fail-closed §5.3 policy validation before building argv or spawning subprocess.
        try:
            validate_safe_nuclei_config(self._config_path)
            validated_host = normalize_and_validate_hostname(
                ctx.hostname,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            )
            if not is_dev_mock_host(
                validated_host,
                allow_mock_hosts=ctx.allow_mock_hosts,
                env=ctx.env,
            ):
                if not ctx.resolved_ips:
                    raise SSRFBlockedError("No resolved IP addresses supplied for target host.")
                for ip in ctx.resolved_ips:
                    validate_ip(ip)
        except (ValueError, InvalidHostnameError, SSRFBlockedError) as exc:
            logger.warning("nuclei_preflight_guardrail_rejected", reason=str(exc))
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
                status="error",
            )

        target_url = _format_target_url(ctx.scheme, validated_host, ctx.port)
        argv = [
            resolved_binary,
            "-config",
            str(self._config_path),
            "-jsonl",
            "-silent",
            "-u",
            target_url,
            "--",
        ]
        timeout_budget = min(ctx.timeout_seconds, MAX_NUCLEI_TIMEOUT_SECONDS)

        try:
            if self._runner is not None:
                res = await self._runner(argv, timeout_budget, MAX_NUCLEI_OUTPUT_BYTES)
            else:
                res = await run_safe_subprocess(
                    argv,
                    timeout_seconds=timeout_budget,
                    max_output_bytes=MAX_NUCLEI_OUTPUT_BYTES,
                )
        except SubprocessTimeoutError as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
                status="timeout",
            )
        except (SubprocessOutputLimitError, OSError) as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
                status="error",
            )

        parsed_findings = parse_nuclei_jsonl(res.stdout, asset_value=target_url)
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(),
            findings=tuple(parsed_findings),
            duration_ms=duration_ms,
            error=None,
            status="ok",
        )


NucleiPlugin = NucleiSafePlugin
