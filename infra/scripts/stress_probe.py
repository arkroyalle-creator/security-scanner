#!/usr/bin/env python3
"""Live local stack load-stress probe (stdlib-only, strictly typed for mypy --strict).

Sends N concurrent requests distributed across core SecScan API endpoints, computes
status distributions and p50/p95/p99/max latency in milliseconds, and exits non-zero
if any 5xx response occurs or p95 exceeds the configured latency threshold.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass


@dataclass(frozen=True)
class ProbeSample:
    """Single HTTP probe outcome."""

    path: str
    status_code: int
    latency_ms: float
    error: str | None = None


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[idx]


def _http_get(
    base_url: str,
    path: str,
    headers: dict[str, str],
    timeout_seconds: float,
) -> ProbeSample:
    url = f"{base_url.rstrip('/')}{path}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            resp.read()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return ProbeSample(path=path, status_code=int(resp.status), latency_ms=elapsed_ms)
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        exc.read()
        return ProbeSample(path=path, status_code=int(exc.code), latency_ms=elapsed_ms)
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return ProbeSample(
            path=path,
            status_code=599,
            latency_ms=elapsed_ms,
            error=f"{type(exc).__name__}: {exc}",
        )


def _discover_first_domain_id(
    base_url: str,
    org_id: str,
    headers: dict[str, str],
    timeout_seconds: float,
) -> str | None:
    url = f"{base_url.rstrip('/')}/api/v1/orgs/{org_id}/domains?limit=5"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            items = payload.get("items", [])
            if isinstance(items, list) and items and isinstance(items[0], dict):
                dom_id = items[0].get("id")
                return str(dom_id) if dom_id else None
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError, ValueError):
        return None
    return None


def build_target_paths(org_id: str, domain_id: str | None) -> list[str]:
    """Assemble the balanced set of health, telemetry, and authenticated tenant endpoints."""
    paths = [
        "/healthz",
        "/readyz",
        "/metrics",
        f"/api/v1/orgs/{org_id}/overview",
        f"/api/v1/orgs/{org_id}/domains",
        f"/api/v1/orgs/{org_id}/scans",
    ]
    if domain_id:
        paths.append(f"/api/v1/orgs/{org_id}/domains/{domain_id}/assets")
        paths.append(f"/api/v1/orgs/{org_id}/domains/{domain_id}/findings")
    return paths


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SecScan API local load-stress probe.")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Target API base URL")
    parser.add_argument("--org-id", required=True, help="Target Organization UUID")
    parser.add_argument("--user-id", required=True, help="Local dev X-User-ID UUID")
    parser.add_argument("--domain-id", default=None, help="Optional Domain UUID (auto-discovered)")
    parser.add_argument("--concurrency", type=int, default=20, help="Concurrent worker threads")
    parser.add_argument("--requests", type=int, default=120, help="Total requests to send")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds")
    parser.add_argument(
        "--max-p95-ms",
        type=float,
        default=1000.0,
        help="Fail threshold for p95 latency (ms)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if not str(args.base_url).startswith(("http://", "https://")):
        print("ERROR: --base-url must start with http:// or https://", file=sys.stderr)
        return 2

    headers = {
        "Accept": "application/json",
        "X-User-ID": str(args.user_id),
    }
    domain_id: str | None = args.domain_id or _discover_first_domain_id(
        args.base_url,
        args.org_id,
        headers,
        args.timeout,
    )
    target_paths = build_target_paths(args.org_id, domain_id)
    schedule = [target_paths[i % len(target_paths)] for i in range(max(1, args.requests))]

    wall_start = time.perf_counter()
    samples: list[ProbeSample] = []
    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        futures = [
            pool.submit(_http_get, args.base_url, path, headers, args.timeout)
            for path in schedule
        ]
        for fut in as_completed(futures):
            samples.append(fut.result())
    wall_elapsed = time.perf_counter() - wall_start

    latencies = sorted(s.latency_ms for s in samples)
    status_classes: Counter[str] = Counter()
    exact_codes: Counter[int] = Counter()
    for s in samples:
        exact_codes[s.status_code] += 1
        bucket = f"{s.status_code // 100}xx"
        status_classes[bucket] += 1

    p50 = _percentile(latencies, 50.0)
    p95 = _percentile(latencies, 95.0)
    p99 = _percentile(latencies, 99.0)
    max_ms = latencies[-1] if latencies else 0.0
    count_5xx = status_classes.get("5xx", 0)

    print("============================================================")
    print(" SecScan Build #25 Live Load-Stress Probe Summary")
    print("============================================================")
    print(f" Target URL        : {args.base_url}")
    print(f" Endpoints Probed  : {len(target_paths)} ({', '.join(target_paths)})")
    print(f" Requests / Conc.  : {len(samples)} @ concurrency={args.concurrency}")
    throughput = len(samples) / max(wall_elapsed, 0.001)
    print(f" Wall Duration     : {wall_elapsed:.2f}s ({throughput:.1f} req/s)")
    print(
        f" Status Classes    : 2xx={status_classes.get('2xx', 0)} "
        f"4xx={status_classes.get('4xx', 0)} 5xx={count_5xx}"
    )
    print(f" Exact Statuses    : {dict(sorted(exact_codes.items()))}")
    print(f" Latency (ms)      : p50={p50:.1f}  p95={p95:.1f}  p99={p99:.1f}  max={max_ms:.1f}")
    print("============================================================")

    errors = [s for s in samples if s.error is not None]
    if errors:
        for err in errors[:5]:
            print(f" ERROR {err.path}: {err.error}", file=sys.stderr)

    if count_5xx > 0:
        print(f"FAIL: Detected {count_5xx} 5xx server/network responses.", file=sys.stderr)
        return 1
    if p95 > args.max_p95_ms:
        print(
            f"FAIL: p95 latency {p95:.1f}ms exceeded threshold {args.max_p95_ms:.1f}ms.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
