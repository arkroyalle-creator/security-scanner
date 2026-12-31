#!/usr/bin/env python3
"""Stdlib-only local lab scan benchmark harness for mock-target and OWASP Juice Shop."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from typing import Any

DEFAULT_API_URL = "http://127.0.0.1:8000"
DEFAULT_DEV_USER_ID = "11111111-1111-4111-8111-111111111111"
_TERMINAL_STATUSES = frozenset({"completed", "partial", "failed", "cancelled"})
_ORG_ID_RE = re.compile(r"Organization ID\s*:\s*([0-9a-fA-F-]{36})")


def _validate_http_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        raise ValueError(f"Unsupported URL scheme (expected http:// or https://): {url!r}")
    return url


def _api_request(
    *,
    base_url: str,
    path: str,
    method: str = "GET",
    headers: dict[str, str],
    body: dict[str, Any] | None = None,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    url = _validate_http_url(f"{base_url.rstrip('/')}{path}")
    raw_body: bytes | None = None
    req_headers = dict(headers)
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=raw_body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if not isinstance(payload, dict):
                raise TypeError(f"Unexpected non-object JSON response from {path}")
            return payload
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {exc.code} on {method} {path}: {detail}") from exc


def _discover_org_id(*, with_lab: bool) -> str:
    env_org = os.environ.get("SECSCAN_ORG_ID", "").strip()
    if env_org:
        return env_org

    cmd = ["docker", "compose", "exec", "-T", "api", "python", "-m", "app.scripts.seed_dev"]
    if with_lab:
        cmd.append("--with-lab")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            "Unable to auto-discover Organization ID via seed_dev; pass --org-id explicitly.\n"
            f"stderr: {proc.stderr.strip()}"
        )
    match = _ORG_ID_RE.search(proc.stdout)
    if match is None:
        raise RuntimeError("Could not parse Organization ID from seed_dev output.")
    return match.group(1)


def _find_domain_id(
    *,
    base_url: str,
    org_id: str,
    hostname: str,
    headers: dict[str, str],
) -> str:
    res = _api_request(
        base_url=base_url,
        path=f"/api/v1/orgs/{org_id}/domains?limit=100",
        headers=headers,
    )
    items = res.get("items", [])
    if not isinstance(items, list):
        raise TypeError("Invalid domains response from API.")
    target = hostname.strip().lower()
    for item in items:
        if isinstance(item, dict) and str(item.get("hostname", "")).strip().lower() == target:
            dom_id = item.get("id")
            if isinstance(dom_id, str):
                return dom_id
    raise RuntimeError(
        f"Domain '{hostname}' not found in organization {org_id}. "
        "Run 'make lab-seed' (for juice-shop) or 'make seed' (for mock-target) first."
    )


def run_benchmark(
    *,
    api_url: str,
    org_id: str,
    user_id: str,
    hostname: str,
    timeout_seconds: float,
    poll_interval: float,
) -> int:
    """Trigger scan, poll until completion, and print plugin/severity/check breakdown."""
    headers = {"X-User-ID": user_id, "Accept": "application/json"}
    domain_id = _find_domain_id(
        base_url=api_url,
        org_id=org_id,
        hostname=hostname,
        headers=headers,
    )

    started = time.perf_counter()
    trigger_resp = _api_request(
        base_url=api_url,
        path=f"/api/v1/orgs/{org_id}/scans",
        method="POST",
        headers=headers,
        body={"domain_id": domain_id, "trigger_type": "manual"},
    )
    scan_id = str(trigger_resp["id"])
    print(f"[benchmark] Triggered scan {scan_id} for host '{hostname}' (domain={domain_id})")

    deadline = time.monotonic() + timeout_seconds
    final_scan: dict[str, Any] = trigger_resp
    while time.monotonic() < deadline:
        scan_resp = _api_request(
            base_url=api_url,
            path=f"/api/v1/orgs/{org_id}/scans/{scan_id}",
            headers=headers,
        )
        final_scan = scan_resp
        status = str(scan_resp.get("status", "unknown")).lower()
        if status in _TERMINAL_STATUSES:
            break
        time.sleep(poll_interval)
    else:
        print(f"[benchmark] ERROR: Scan {scan_id} timed out after {timeout_seconds:.0f}s.")
        return 1

    elapsed_s = time.perf_counter() - started
    final_status = str(final_scan.get("status", "unknown"))
    score = final_scan.get("score")
    findings_resp = _api_request(
        base_url=api_url,
        path=f"/api/v1/orgs/{org_id}/scans/{scan_id}/findings?limit=200",
        headers=headers,
    )
    items = findings_resp.get("items", [])
    finding_list = [f for f in items if isinstance(f, dict)] if isinstance(items, list) else []

    by_plugin: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_check: Counter[str] = Counter()

    for finding in finding_list:
        plugin_id = str(finding.get("plugin_id", "unknown"))
        severity = str(finding.get("severity", "info")).lower()
        ev = finding.get("evidence")
        check_id = (
            str(ev.get("check_id") or ev.get("rule_id") or finding.get("title", "unknown"))
            if isinstance(ev, dict)
            else str(finding.get("title", "unknown"))
        )
        by_plugin[plugin_id] += 1
        by_severity[severity] += 1
        by_check[f"{plugin_id}/{check_id}"] += 1

    print("============================================================")
    print(f" SecScan Lab Benchmark Summary — {hostname}")
    print("============================================================")
    print(f" Scan ID        : {scan_id}")
    print(f" Status         : {final_status}")
    print(f" Security Score : {score}/100")
    print(f" Duration       : {elapsed_s:.2f}s")
    print(f" Total Findings : {len(finding_list)}")
    print("------------------------------------------------------------")
    print(" By Severity:")
    for sev in ("critical", "high", "medium", "low", "info"):
        print(f"   {sev:<10} : {by_severity.get(sev, 0)}")
    print("------------------------------------------------------------")
    print(" By Plugin:")
    for plugin_id, count in sorted(by_plugin.items()):
        print(f"   {plugin_id:<26} : {count}")
    print("------------------------------------------------------------")
    print(" By Check ID:")
    for check_key, count in sorted(by_check.items()):
        print(f"   {check_key:<52} : {count}")
    print("============================================================")

    if final_status not in ("completed", "partial"):
        err_code = final_scan.get("error_code")
        err_msg = final_scan.get("error_message")
        print(f"[benchmark] Scan did not complete cleanly: {err_code} — {err_msg}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Trigger and benchmark a local SecScan scan against mock-target or juice-shop.",
    )
    parser.add_argument(
        "--hostname",
        default="mock-target",
        help="Target dev hostname registered in Acme Security Demo (e.g. mock-target, juice-shop).",
    )
    parser.add_argument("--api-url", default=DEFAULT_API_URL, help="Local SecScan API base URL.")
    parser.add_argument("--org-id", default="", help="Organization UUID (auto-discovered if omitted).")
    parser.add_argument(
        "--user-id",
        default=DEFAULT_DEV_USER_ID,
        help="Dev X-User-ID header value.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Max seconds to wait for scan completion.",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=1.5,
        help="Polling interval in seconds.",
    )
    args = parser.parse_args(argv)

    try:
        org_id = args.org_id.strip() or _discover_org_id(with_lab=(args.hostname == "juice-shop"))
        exit_code = run_benchmark(
            api_url=args.api_url,
            org_id=org_id,
            user_id=args.user_id,
            hostname=args.hostname,
            timeout_seconds=args.timeout,
            poll_interval=args.poll_interval,
        )
    except (RuntimeError, TypeError, ValueError, OSError, urllib.error.URLError) as exc:
        print(f"[benchmark] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
