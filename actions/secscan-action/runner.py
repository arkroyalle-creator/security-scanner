"""Zero-dependency GitHub Action runner for SecScan AI CI/CD security gates.

Uses Python 3.12 standard library only so it executes immediately on ubuntu-latest
without pip installs. Never prints or logs api_key to stdout, stderr, GITHUB_OUTPUT,
or GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol, TextIO

GateStatus = Literal["passed", "failed"]

ALLOWED_FAIL_SEVERITIES: frozenset[str] = frozenset(
    {"critical", "high", "medium", "low", "none"}
)
SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}
TERMINAL_SCAN_STATUSES: frozenset[str] = frozenset({"completed", "failed", "cancelled"})


class ActionInputError(ValueError):
    """Raised when an action input fails validation."""


@dataclass(frozen=True)
class HttpResponse:
    """Minimal HTTP response container for stdlib and test clients."""

    status_code: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        """Parse UTF-8 JSON body."""
        return json.loads(self.body.decode("utf-8"))


class HttpClient(Protocol):
    """Dependency-injectable HTTP client protocol."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> HttpResponse:
        """Execute an HTTP request and return status, body, and headers."""


class UrllibHttpClient:
    """Standard-library HTTP client built on urllib.request."""

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> HttpResponse:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise ActionInputError("Only http:// and https:// API URLs are permitted.")

        # Scheme is strictly allowlisted to http/https above.
        req = urllib.request.Request(  # noqa: S310
            url=url,
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(
                    status_code=int(resp.status),
                    body=resp.read(),
                    headers=resp_headers,
                )
        except urllib.error.HTTPError as exc:
            err_body = exc.read() if exc.fp is not None else b""
            err_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return HttpResponse(
                status_code=int(exc.code),
                body=err_body,
                headers=err_headers,
            )


@dataclass(frozen=True)
class ActionConfig:
    """Validated runtime inputs for the SecScan GitHub Action."""

    api_url: str
    org_id: str
    domain_id: str
    api_key: str
    fail_on_severity: str = "high"
    poll_interval_seconds: float = 5.0
    timeout_seconds: float = 300.0
    sarif_output_path: str = "secscan-results.sarif"


@dataclass(frozen=True)
class ActionResult:
    """Structured outcome returned by run_action."""

    exit_code: int
    gate_status: GateStatus
    scan_id: str | None = None
    security_score: int | None = None
    findings_count: int = 0
    sarif_path: str | None = None
    severity_counts: dict[str, int] = field(default_factory=dict)
    error_message: str | None = None


def _scrub_secret(text: str, secret: str) -> str:
    """Defensively scrub api_key from any diagnostic string before logging."""
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")


def _extract_error_detail(response: HttpResponse, secret: str) -> str:
    """Extract RFC 7807 detail from an error response without leaking api_key."""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            detail = payload.get("detail") or payload.get("title")
            if isinstance(detail, str) and detail.strip():
                return _scrub_secret(detail.strip(), secret)
    except (ValueError, UnicodeDecodeError):
        pass
    raw = response.body.decode("utf-8", errors="replace").strip()[:300]
    return _scrub_secret(raw or f"HTTP {response.status_code}", secret)


def validate_config(config: ActionConfig) -> ActionConfig:
    """Validate and normalize ActionConfig inputs (fail-closed)."""
    api_url = config.api_url.strip().rstrip("/")
    parsed = urllib.parse.urlsplit(api_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ActionInputError("api-url must start with http:// or https:// and include a host.")

    try:
        org_uuid = str(uuid.UUID(config.org_id.strip()))
    except ValueError as exc:
        raise ActionInputError("org-id must be a valid UUID.") from exc

    try:
        domain_uuid = str(uuid.UUID(config.domain_id.strip()))
    except ValueError as exc:
        raise ActionInputError("domain-id must be a valid UUID.") from exc

    api_key = config.api_key.strip()
    if not api_key:
        raise ActionInputError("api-key must not be empty.")

    fail_on_severity = config.fail_on_severity.strip().lower()
    if fail_on_severity not in ALLOWED_FAIL_SEVERITIES:
        allowed = ", ".join(sorted(ALLOWED_FAIL_SEVERITIES))
        raise ActionInputError(f"fail-on-severity must be one of: {allowed}.")

    if config.poll_interval_seconds <= 0:
        raise ActionInputError("poll-interval-seconds must be greater than 0.")
    if config.timeout_seconds <= 0:
        raise ActionInputError("timeout-seconds must be greater than 0.")

    sarif_output_path = config.sarif_output_path.strip()
    if not sarif_output_path:
        raise ActionInputError("sarif-output-path must not be empty.")

    return ActionConfig(
        api_url=api_url,
        org_id=org_uuid,
        domain_id=domain_uuid,
        api_key=api_key,
        fail_on_severity=fail_on_severity,
        poll_interval_seconds=config.poll_interval_seconds,
        timeout_seconds=config.timeout_seconds,
        sarif_output_path=sarif_output_path,
    )


def build_idempotency_key(env: Mapping[str, str]) -> str:
    """Build deterministic Idempotency-Key from GitHub Actions run metadata or uuid4."""
    run_id = env.get("GITHUB_RUN_ID", "").strip()
    if run_id:
        run_attempt = env.get("GITHUB_RUN_ATTEMPT", "1").strip() or "1"
        return f"github-{run_id}-{run_attempt}"
    return f"secscan-{uuid.uuid4()}"


def _write_atomic(path: Path, data: bytes) -> None:
    """Atomically write bytes to destination path using a sibling temp file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".secscan-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def evaluate_sarif_gate(
    sarif_payload: dict[str, Any],
    *,
    fail_on_severity: str,
) -> tuple[GateStatus, int, dict[str, int]]:
    """Evaluate open SARIF findings against fail_on_severity threshold."""
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    runs = sarif_payload.get("runs")
    results: list[Any] = []
    if isinstance(runs, list) and runs and isinstance(runs[0], dict):
        raw_results = runs[0].get("results")
        if isinstance(raw_results, list):
            results = raw_results

    highest_rank = -1
    open_count = 0

    for item in results:
        if not isinstance(item, dict):
            continue
        props = item.get("properties")
        props_dict = props if isinstance(props, dict) else {}

        raw_status = props_dict.get("status")
        if isinstance(raw_status, str) and raw_status.strip().lower() != "open":
            continue

        raw_sev = props_dict.get("severity")
        if isinstance(raw_sev, str) and raw_sev.strip().lower() in SEVERITY_RANK:
            sev = raw_sev.strip().lower()
        else:
            level = str(item.get("level", "note")).lower()
            sev = "high" if level == "error" else "medium" if level == "warning" else "info"

        counts[sev] += 1
        open_count += 1
        highest_rank = max(highest_rank, SEVERITY_RANK[sev])

    if fail_on_severity == "none":
        return ("passed", open_count, counts)

    threshold_rank = SEVERITY_RANK[fail_on_severity]
    if open_count > 0 and highest_rank >= threshold_rank:
        return ("failed", open_count, counts)
    return ("passed", open_count, counts)


def _write_github_output(
    env: Mapping[str, str],
    result: ActionResult,
    *,
    secret: str,
) -> None:
    output_path_raw = env.get("GITHUB_OUTPUT", "").strip()
    if not output_path_raw:
        return
    lines = [
        f"scan-id={result.scan_id or ''}",
        f"security-score={'' if result.security_score is None else result.security_score}",
        f"findings-count={result.findings_count}",
        f"sarif-path={result.sarif_path or ''}",
        f"gate-status={result.gate_status}",
    ]
    safe_content = _scrub_secret("\n".join(lines) + "\n", secret)
    with Path(output_path_raw).open("a", encoding="utf-8") as handle:
        handle.write(safe_content)


def _write_github_summary(
    env: Mapping[str, str],
    config: ActionConfig,
    result: ActionResult,
) -> None:
    summary_path_raw = env.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path_raw:
        return

    counts = result.severity_counts
    score_str = "N/A" if result.security_score is None else f"{result.security_score}/100"
    verdict_badge = "PASSED" if result.gate_status == "passed" else "FAILED"

    lines = [
        "## SecScan AI Security Gate",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Gate Status | **{verdict_badge}** |",
        f"| Scan ID | `{result.scan_id or 'N/A'}` |",
        f"| Security Score | **{score_str}** |",
        f"| Fail Threshold | `{config.fail_on_severity}` |",
        f"| Open Findings | `{result.findings_count}` |",
        f"| SARIF Report | `{result.sarif_path or 'N/A'}` |",
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        (
            f"| {counts.get('critical', 0)} | {counts.get('high', 0)} | "
            f"{counts.get('medium', 0)} | {counts.get('low', 0)} | "
            f"{counts.get('info', 0)} |"
        ),
        "",
    ]
    if result.error_message:
        lines.append(f"> Error: {_scrub_secret(result.error_message, config.api_key)}")
        lines.append("")

    safe_md = _scrub_secret("\n".join(lines), config.api_key)
    with Path(summary_path_raw).open("a", encoding="utf-8") as handle:
        handle.write(safe_md)


def run_action(
    raw_config: ActionConfig,
    *,
    http_client: HttpClient | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    env: Mapping[str, str] | None = None,
    stdout: TextIO = sys.stdout,
    stderr: TextIO = sys.stderr,
) -> ActionResult:
    """Execute trigger -> poll -> SARIF download -> severity gate end-to-end."""
    active_env = env if env is not None else os.environ
    config = validate_config(raw_config)
    client: HttpClient = http_client if http_client is not None else UrllibHttpClient()
    secret = config.api_key

    def _finalize(result: ActionResult) -> ActionResult:
        _write_github_output(active_env, result, secret=secret)
        _write_github_summary(active_env, config, result)
        return result

    idempotency_key = build_idempotency_key(active_env)
    trigger_url = (
        f"{config.api_url}/api/v1/orgs/{config.org_id}/domains/{config.domain_id}/scans"
    )
    trigger_headers = {
        "X-API-Key": secret,
        "Idempotency-Key": idempotency_key,
        "X-SecScan-Trigger": "github_action",
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    try:
        trigger_resp = client.request("POST", trigger_url, headers=trigger_headers, body=b"{}")
    except Exception as exc:
        msg = _scrub_secret(f"Failed to trigger scan: {exc}", secret)
        print(msg, file=stderr)
        return _finalize(ActionResult(exit_code=1, gate_status="failed", error_message=msg))

    if not (200 <= trigger_resp.status_code < 300):
        detail = _extract_error_detail(trigger_resp, secret)
        msg = f"Trigger scan failed (HTTP {trigger_resp.status_code}): {detail}"
        print(_scrub_secret(msg, secret), file=stderr)
        return _finalize(ActionResult(exit_code=1, gate_status="failed", error_message=msg))

    try:
        trigger_data = trigger_resp.json()
        scan_id = str(trigger_data["id"])
    except (ValueError, KeyError, TypeError) as exc:
        msg = f"Invalid scan trigger response payload: {exc}"
        print(_scrub_secret(msg, secret), file=stderr)
        return _finalize(ActionResult(exit_code=1, gate_status="failed", error_message=msg))

    print(f"Triggered SecScan job {scan_id}; polling for completion...", file=stdout)

    poll_url = f"{config.api_url}/api/v1/orgs/{config.org_id}/scans/{scan_id}"
    poll_headers = {
        "X-API-Key": secret,
        "Accept": "application/json",
    }
    deadline = clock() + config.timeout_seconds
    scan_status = "queued"
    security_score: int | None = None

    while True:
        try:
            poll_resp = client.request("GET", poll_url, headers=poll_headers)
        except Exception as exc:
            msg = _scrub_secret(f"Failed to poll scan {scan_id}: {exc}", secret)
            print(msg, file=stderr)
            return _finalize(
                ActionResult(
                    exit_code=1,
                    gate_status="failed",
                    scan_id=scan_id,
                    error_message=msg,
                )
            )

        if not (200 <= poll_resp.status_code < 300):
            detail = _extract_error_detail(poll_resp, secret)
            msg = f"Poll scan failed (HTTP {poll_resp.status_code}): {detail}"
            print(_scrub_secret(msg, secret), file=stderr)
            return _finalize(
                ActionResult(
                    exit_code=1,
                    gate_status="failed",
                    scan_id=scan_id,
                    error_message=msg,
                )
            )

        try:
            poll_data = poll_resp.json()
            scan_status = str(poll_data.get("status", "")).lower()
            raw_score = poll_data.get("score")
            security_score = int(raw_score) if isinstance(raw_score, int) else None
        except (ValueError, TypeError) as exc:
            msg = f"Invalid scan poll payload: {exc}"
            print(_scrub_secret(msg, secret), file=stderr)
            return _finalize(
                ActionResult(
                    exit_code=1,
                    gate_status="failed",
                    scan_id=scan_id,
                    error_message=msg,
                )
            )

        if scan_status == "completed":
            break
        if scan_status in TERMINAL_SCAN_STATUSES:
            msg = f"Scan {scan_id} ended with non-completed status '{scan_status}'."
            print(msg, file=stderr)
            return _finalize(
                ActionResult(
                    exit_code=1,
                    gate_status="failed",
                    scan_id=scan_id,
                    security_score=security_score,
                    error_message=msg,
                )
            )

        remaining = deadline - clock()
        if remaining <= 0:
            msg = (
                f"Timed out after {config.timeout_seconds:.0f}s waiting for scan {scan_id} "
                f"(last status: '{scan_status}')."
            )
            print(msg, file=stderr)
            return _finalize(
                ActionResult(
                    exit_code=1,
                    gate_status="failed",
                    scan_id=scan_id,
                    security_score=security_score,
                    error_message=msg,
                )
            )

        sleeper(min(config.poll_interval_seconds, remaining))

    sarif_url = f"{config.api_url}/api/v1/orgs/{config.org_id}/scans/{scan_id}/report.sarif"
    sarif_headers = {
        "X-API-Key": secret,
        "Accept": "application/sarif+json",
    }
    try:
        sarif_resp = client.request("GET", sarif_url, headers=sarif_headers)
    except Exception as exc:
        msg = _scrub_secret(f"Failed to download SARIF report: {exc}", secret)
        print(msg, file=stderr)
        return _finalize(
            ActionResult(
                exit_code=1,
                gate_status="failed",
                scan_id=scan_id,
                security_score=security_score,
                error_message=msg,
            )
        )

    if not (200 <= sarif_resp.status_code < 300):
        detail = _extract_error_detail(sarif_resp, secret)
        msg = f"SARIF download failed (HTTP {sarif_resp.status_code}): {detail}"
        print(_scrub_secret(msg, secret), file=stderr)
        return _finalize(
            ActionResult(
                exit_code=1,
                gate_status="failed",
                scan_id=scan_id,
                security_score=security_score,
                error_message=msg,
            )
        )

    try:
        sarif_payload = sarif_resp.json()
        if not isinstance(sarif_payload, dict):
            raise ValueError("SARIF payload must be a JSON object.")
    except (ValueError, UnicodeDecodeError) as exc:
        msg = f"Invalid SARIF JSON payload: {exc}"
        print(_scrub_secret(msg, secret), file=stderr)
        return _finalize(
            ActionResult(
                exit_code=1,
                gate_status="failed",
                scan_id=scan_id,
                security_score=security_score,
                error_message=msg,
            )
        )

    sarif_dest = Path(config.sarif_output_path)
    _write_atomic(sarif_dest, sarif_resp.body)

    gate_status, findings_count, severity_counts = evaluate_sarif_gate(
        sarif_payload,
        fail_on_severity=config.fail_on_severity,
    )
    exit_code = 0 if gate_status == "passed" else 1

    print(
        f"Scan {scan_id} completed (score={security_score}, open_findings={findings_count}, "
        f"gate={gate_status}). SARIF saved to {sarif_dest}.",
        file=stdout,
    )
    return _finalize(
        ActionResult(
            exit_code=exit_code,
            gate_status=gate_status,
            scan_id=scan_id,
            security_score=security_score,
            findings_count=findings_count,
            sarif_path=str(sarif_dest),
            severity_counts=severity_counts,
        )
    )


def _config_from_env(env: Mapping[str, str]) -> ActionConfig:
    try:
        poll_interval = float(env.get("INPUT_POLL_INTERVAL_SECONDS", "5"))
        timeout_seconds = float(env.get("INPUT_TIMEOUT_SECONDS", "300"))
    except ValueError as exc:
        raise ActionInputError(
            "poll-interval-seconds and timeout-seconds must be numeric."
        ) from exc

    return ActionConfig(
        api_url=env.get("INPUT_API_URL", ""),
        org_id=env.get("INPUT_ORG_ID", ""),
        domain_id=env.get("INPUT_DOMAIN_ID", ""),
        api_key=env.get("INPUT_API_KEY", ""),
        fail_on_severity=env.get("INPUT_FAIL_ON_SEVERITY", "high"),
        poll_interval_seconds=poll_interval,
        timeout_seconds=timeout_seconds,
        sarif_output_path=env.get("INPUT_SARIF_OUTPUT_PATH", "secscan-results.sarif"),
    )


def main() -> int:
    """CLI entrypoint invoked by action.yml."""
    try:
        cfg = _config_from_env(os.environ)
        result = run_action(cfg)
        return result.exit_code
    except ActionInputError as exc:
        secret = os.environ.get("INPUT_API_KEY", "")
        print(_scrub_secret(f"Configuration error: {exc}", secret), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
