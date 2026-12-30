"""Unit tests for the zero-dependency SecScan AI GitHub Action runner."""

from __future__ import annotations

import io
import json
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

# Ensure sibling runner.py is importable whether invoked from repo root or action dir.
_ACTION_DIR = Path(__file__).resolve().parent
if str(_ACTION_DIR) not in sys.path:
    sys.path.insert(0, str(_ACTION_DIR))

from runner import (  # noqa: E402
    ActionConfig,
    ActionInputError,
    HttpResponse,
    build_idempotency_key,
    run_action,
    validate_config,
)

# Synthetic token built via concatenation (PUSH_PROTECTION_CLEAN).
_SYNTHETIC_API_KEY = "secscan_" + "k_" + "unit_test_secret_0123456789abcdef0123456789abcdef"


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class _MockHttpClient:
    def __init__(self, responses: list[HttpResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None = None,
        timeout: float = 30.0,
    ) -> HttpResponse:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
            }
        )
        if not self._responses:
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")
        return self._responses.pop(0)


def _json_response(status_code: int, payload: dict[str, Any]) -> HttpResponse:
    return HttpResponse(
        status_code=status_code,
        body=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
    )


def _sample_sarif(results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SecScan AI", "version": "1.0.0", "rules": []}},
                "results": results,
            }
        ],
    }


def _make_config(tmp_path: Path, *, fail_on_severity: str = "high") -> ActionConfig:
    return ActionConfig(
        api_url="https://api.secscan.example/",
        org_id=str(uuid.uuid4()),
        domain_id=str(uuid.uuid4()),
        api_key=_SYNTHETIC_API_KEY,
        fail_on_severity=fail_on_severity,
        poll_interval_seconds=2.0,
        timeout_seconds=10.0,
        sarif_output_path=str(tmp_path / "out" / "secscan-results.sarif"),
    )


def test_happy_path_passed_writes_sarif_outputs_and_summary(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, fail_on_severity="high")
    scan_id = str(uuid.uuid4())
    gh_output = tmp_path / "github_output.txt"
    gh_summary = tmp_path / "github_summary.md"

    sarif_doc = _sample_sarif(
        [
            {
                "ruleId": "passive_http_hygiene/missing_csp",
                "level": "warning",
                "message": {"text": "Missing CSP"},
                "properties": {"severity": "medium", "status": "open"},
            }
        ]
    )
    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": "running", "score": None}),
            _json_response(200, {"id": scan_id, "status": "completed", "score": 91}),
            _json_response(200, sarif_doc),
        ]
    )
    clock = _FakeClock()
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    result = run_action(
        cfg,
        http_client=client,
        clock=clock,
        sleeper=clock.sleep,
        env={
            "GITHUB_RUN_ID": "123456",
            "GITHUB_RUN_ATTEMPT": "2",
            "GITHUB_OUTPUT": str(gh_output),
            "GITHUB_STEP_SUMMARY": str(gh_summary),
        },
        stdout=stdout_buf,
        stderr=stderr_buf,
    )

    assert result.exit_code == 0
    assert result.gate_status == "passed"
    assert result.scan_id == scan_id
    assert result.security_score == 91
    assert result.findings_count == 1
    assert clock.sleeps == [2.0]

    # Trigger call headers check
    trigger_call = client.calls[0]
    assert trigger_call["method"] == "POST"
    assert trigger_call["headers"]["X-API-Key"] == _SYNTHETIC_API_KEY
    assert trigger_call["headers"]["X-SecScan-Trigger"] == "github_action"
    assert trigger_call["headers"]["Idempotency-Key"] == "github-123456-2"

    # SARIF file written atomically
    sarif_path = Path(cfg.sarif_output_path)
    assert sarif_path.exists()
    assert json.loads(sarif_path.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # $GITHUB_OUTPUT & $GITHUB_STEP_SUMMARY written cleanly without secret
    out_text = gh_output.read_text(encoding="utf-8")
    sum_text = gh_summary.read_text(encoding="utf-8")
    assert f"scan-id={scan_id}" in out_text
    assert "security-score=91" in out_text
    assert "findings-count=1" in out_text
    assert "gate-status=passed" in out_text
    assert "**PASSED**" in sum_text
    assert "91/100" in sum_text
    assert _SYNTHETIC_API_KEY not in out_text
    assert _SYNTHETIC_API_KEY not in sum_text
    assert _SYNTHETIC_API_KEY not in stdout_buf.getvalue()
    assert _SYNTHETIC_API_KEY not in stderr_buf.getvalue()


def test_severity_gate_fails_when_critical_exceeds_high_threshold(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, fail_on_severity="high")
    scan_id = str(uuid.uuid4())
    gh_output = tmp_path / "github_output.txt"

    sarif_doc = _sample_sarif(
        [
            {
                "ruleId": "api_security/exposed_git_head",
                "level": "error",
                "message": {"text": "Exposed .git/HEAD"},
                "properties": {"severity": "critical", "status": "open"},
            }
        ]
    )
    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": "completed", "score": 52}),
            _json_response(200, sarif_doc),
        ]
    )
    clock = _FakeClock()

    result = run_action(
        cfg,
        http_client=client,
        clock=clock,
        sleeper=clock.sleep,
        env={"GITHUB_OUTPUT": str(gh_output)},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    assert result.exit_code == 1
    assert result.gate_status == "failed"
    assert result.findings_count == 1
    assert result.severity_counts["critical"] == 1
    assert "gate-status=failed" in gh_output.read_text(encoding="utf-8")


def test_severity_gate_ignores_non_open_findings(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, fail_on_severity="high")
    scan_id = str(uuid.uuid4())

    sarif_doc = _sample_sarif(
        [
            {
                "ruleId": "api_security/exposed_git_head",
                "level": "error",
                "message": {"text": "Fixed critical"},
                "properties": {"severity": "critical", "status": "fixed"},
            },
            {
                "ruleId": "passive_http_hygiene/missing_hsts",
                "level": "warning",
                "message": {"text": "Open medium"},
                "properties": {"severity": "medium", "status": "open"},
            },
        ]
    )
    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": "completed", "score": 88}),
            _json_response(200, sarif_doc),
        ]
    )

    result = run_action(
        cfg,
        http_client=client,
        clock=_FakeClock(),
        sleeper=lambda _: None,
        env={},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    assert result.exit_code == 0
    assert result.gate_status == "passed"
    assert result.findings_count == 1


def test_fail_on_severity_none_passes_even_with_critical_finding(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, fail_on_severity="none")
    scan_id = str(uuid.uuid4())

    sarif_doc = _sample_sarif(
        [
            {
                "ruleId": "api_security/exposed_env_file",
                "level": "error",
                "message": {"text": "Exposed .env"},
                "properties": {"severity": "critical", "status": "open"},
            }
        ]
    )
    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": "completed", "score": 40}),
            _json_response(200, sarif_doc),
        ]
    )

    result = run_action(
        cfg,
        http_client=client,
        clock=_FakeClock(),
        sleeper=lambda _: None,
        env={},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    assert result.exit_code == 0
    assert result.gate_status == "passed"
    assert result.findings_count == 1


@pytest.mark.parametrize("terminal_status", ["failed", "cancelled"])
def test_scan_failed_or_cancelled_exits_1(tmp_path: Path, terminal_status: str) -> None:
    cfg = _make_config(tmp_path)
    scan_id = str(uuid.uuid4())

    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": terminal_status, "score": None}),
        ]
    )

    result = run_action(
        cfg,
        http_client=client,
        clock=_FakeClock(),
        sleeper=lambda _: None,
        env={},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    assert result.exit_code == 1
    assert result.gate_status == "failed"
    assert terminal_status in (result.error_message or "")


def test_polling_timeout_exits_1(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    scan_id = str(uuid.uuid4())
    clock = _FakeClock()

    client = _MockHttpClient(
        [
            _json_response(202, {"id": scan_id, "status": "queued"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
            _json_response(200, {"id": scan_id, "status": "running"}),
        ]
    )

    result = run_action(
        cfg,
        http_client=client,
        clock=clock,
        sleeper=clock.sleep,
        env={},
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )

    assert result.exit_code == 1
    assert result.gate_status == "failed"
    assert "Timed out" in (result.error_message or "")


def test_api_key_never_leaked_even_when_server_echoes_secret_in_error(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    gh_output = tmp_path / "github_output.txt"
    gh_summary = tmp_path / "github_summary.md"
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    # Hostile / misconfigured backend echoing api_key back inside a 500 error body.
    client = _MockHttpClient(
        [
            _json_response(
                500,
                {
                    "title": "Internal Error",
                    "detail": f"Upstream echoed credential {_SYNTHETIC_API_KEY} in trace",
                },
            )
        ]
    )

    result = run_action(
        cfg,
        http_client=client,
        clock=_FakeClock(),
        sleeper=lambda _: None,
        env={
            "GITHUB_OUTPUT": str(gh_output),
            "GITHUB_STEP_SUMMARY": str(gh_summary),
        },
        stdout=stdout_buf,
        stderr=stderr_buf,
    )

    assert result.exit_code == 1
    assert result.gate_status == "failed"
    assert "[REDACTED]" in (result.error_message or "")
    for leaked_surface in (
        stdout_buf.getvalue(),
        stderr_buf.getvalue(),
        gh_output.read_text(encoding="utf-8"),
        gh_summary.read_text(encoding="utf-8"),
        result.error_message or "",
    ):
        assert _SYNTHETIC_API_KEY not in leaked_surface


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("api_url", "file:///etc/passwd"),
        ("api_url", "ftp://api.secscan.example"),
        ("org_id", "not-a-uuid"),
        ("domain_id", "not-a-uuid"),
        ("fail_on_severity", "extreme"),
        ("api_key", "   "),
    ],
)
def test_validate_config_rejects_invalid_inputs(
    tmp_path: Path,
    field_name: str,
    bad_value: str,
) -> None:
    base = _make_config(tmp_path)
    kwargs = {
        "api_url": base.api_url,
        "org_id": base.org_id,
        "domain_id": base.domain_id,
        "api_key": base.api_key,
        "fail_on_severity": base.fail_on_severity,
        "poll_interval_seconds": base.poll_interval_seconds,
        "timeout_seconds": base.timeout_seconds,
        "sarif_output_path": base.sarif_output_path,
    }
    kwargs[field_name] = bad_value
    with pytest.raises(ActionInputError):
        validate_config(ActionConfig(**kwargs))  # type: ignore[arg-type]


def test_build_idempotency_key_falls_back_to_uuid_without_github_run_id() -> None:
    key_gh = build_idempotency_key({"GITHUB_RUN_ID": "777", "GITHUB_RUN_ATTEMPT": "3"})
    assert key_gh == "github-777-3"

    key_fallback = build_idempotency_key({})
    assert key_fallback.startswith("secscan-")
    uuid.UUID(key_fallback.removeprefix("secscan-"))
