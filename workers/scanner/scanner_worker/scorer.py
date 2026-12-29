"""Deterministic security score calculator for open findings."""

from collections.abc import Sequence

from scanner_worker.contracts import UnifiedFinding

SEVERITY_DEDUCTIONS: dict[str, int] = {
    "critical": 25,
    "high": 12,
    "medium": 5,
    "low": 2,
    "info": 0,
}


def compute_score_and_summary(
    open_findings: Sequence[UnifiedFinding | str],
) -> tuple[int, dict[str, int]]:
    """Compute a 0..100 security score and per-severity counts for unique open findings."""
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    seen_fingerprints: set[str] = set()
    total_deduction = 0

    for item in open_findings:
        sev: str
        if isinstance(item, UnifiedFinding):
            fp = item.fingerprint()
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)
            sev = item.severity
        else:
            sev = item.lower()

        if sev not in SEVERITY_DEDUCTIONS:
            continue
        counts[sev] += 1
        total_deduction += SEVERITY_DEDUCTIONS[sev]

    counts["total"] = sum(counts[k] for k in SEVERITY_DEDUCTIONS)
    score = max(0, min(100, 100 - total_deduction))
    return (score, counts)
