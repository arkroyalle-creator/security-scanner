"""Curated non-destructive Nuclei plugin wrapper & safe JSONL parser (INV-06 / INV-07 / §5.3)."""

import json
import shutil
import time
from collections.abc import Awaitable, Callable, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from scanner_worker.contracts import (
    BaseScannerPlugin,
    PluginContext,
    PluginResult,
    Severity,
    UnifiedFinding,
)
from scanner_worker.guardrails import (
    SubprocessOutputLimitError,
    SubprocessResult,
    SubprocessTimeoutError,
    redact_dict,
    redact_text,
    run_safe_subprocess,
)
from scanner_worker.logging import get_logger

logger = get_logger(__name__)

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
        stripped = raw.strip()
        return [stripped] if stripped else []
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _format_target_url(scheme: Literal["https", "http"], hostname: str, port: int) -> str:
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def parse_nuclei_jsonl(raw_bytes: bytes, *, asset_value: str) -> list[UnifiedFinding]:
    """Parse newline-delimited Nuclei JSONL safely with edge redaction (INV-06)."""
    findings: list[UnifiedFinding] = []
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
        if isinstance(raw_cvss, int | float):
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

        findings.append(
            UnifiedFinding(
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
        )

    return findings


class NucleiSafePlugin(BaseScannerPlugin):
    """Curated non-destructive Nuclei runner enforcing safe-config.yaml and PGID limits."""

    plugin_id = "nuclei_safe"
    timeout_seconds = 120.0

    def __init__(
        self,
        *,
        binary: str = "nuclei",
        config_path: Path | None = None,
        runner: SubprocessRunnerFn | None = None,
    ) -> None:
        self._binary = binary
        self._config_path = (
            config_path if config_path is not None else resolve_default_nuclei_config()
        )
        self._runner = runner

    async def run(self, ctx: PluginContext) -> PluginResult:
        started = time.perf_counter()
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
            )

        target_url = _format_target_url(ctx.scheme, ctx.hostname, ctx.port)
        argv = [
            resolved_binary,
            "-config",
            str(self._config_path),
            "-jsonl",
            "-silent",
            "-u",
            target_url,
        ]
        timeout_budget = min(ctx.timeout_seconds, self.timeout_seconds)
        max_bytes = 10_485_760

        try:
            if self._runner is not None:
                res = await self._runner(argv, timeout_budget, max_bytes)
            else:
                res = await run_safe_subprocess(
                    argv,
                    timeout_seconds=timeout_budget,
                    max_output_bytes=max_bytes,
                )
        except (SubprocessTimeoutError, SubprocessOutputLimitError, OSError) as exc:
            duration_ms = max(0, int((time.perf_counter() - started) * 1000))
            return PluginResult(
                plugin_id=self.plugin_id,
                assets=(),
                findings=(),
                duration_ms=duration_ms,
                error=redact_text(f"{type(exc).__name__}: {exc}", max_length=300),
            )

        parsed_findings = parse_nuclei_jsonl(res.stdout, asset_value=target_url)
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        return PluginResult(
            plugin_id=self.plugin_id,
            assets=(),
            findings=tuple(parsed_findings),
            duration_ms=duration_ms,
            error=None,
        )
