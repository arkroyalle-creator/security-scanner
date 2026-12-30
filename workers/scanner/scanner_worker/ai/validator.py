"""Anti-hallucination schema and CVE cross-check validator for AI triage outputs (INV-05)."""

import json
import re
from typing import Any, Literal

from pydantic import ValidationError

from scanner_worker.ai.base import AITriageInput, AITriageResult
from scanner_worker.guardrails import redact_text

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*([\s\S]*?)\s*```\s*$", re.IGNORECASE)
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


class AIValidationError(ValueError):
    """Raised when LLM output fails JSON parsing, schema validation, or CVE cross-checking."""


def _strip_code_fences(raw_text: str) -> str:
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.fullmatch(stripped)
    if match is not None:
        return match.group(1).strip()
    return stripped


def _extract_cves(text: str) -> set[str]:
    return {m.group(0).upper() for m in _CVE_PATTERN.finditer(text)}


def _sanitize_str(value: Any, *, max_length: int) -> Any:
    if not isinstance(value, str):
        return value
    return redact_text(value.strip(), max_length=max_length)


def validate_ai_triage_output(
    raw_json_text: str,
    inp: AITriageInput,
    *,
    provider_name: Literal["ollama", "gemini"],
    model_name: str,
) -> AITriageResult:
    """Parse, sanitize, schema-validate, and CVE cross-check raw LLM JSON output."""
    cleaned_json = _strip_code_fences(raw_json_text)
    if not cleaned_json:
        raise AIValidationError("Empty response returned by AI provider.")

    try:
        parsed: Any = json.loads(cleaned_json)
    except json.JSONDecodeError as exc:
        raise AIValidationError(f"AI output is not valid JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise AIValidationError("AI output root must be a JSON object.")

    raw_steps = parsed.get("remediation_steps")
    sanitized_steps: Any = raw_steps
    if isinstance(raw_steps, list):
        sanitized_steps = [
            _sanitize_str(step, max_length=400)
            for step in raw_steps
            if not isinstance(step, str) or step.strip()
        ]

    raw_snippet = parsed.get("code_fix_snippet")
    sanitized_snippet: str | None
    if raw_snippet is None or (isinstance(raw_snippet, str) and not raw_snippet.strip()):
        sanitized_snippet = None
    elif isinstance(raw_snippet, str):
        sanitized_snippet = redact_text(raw_snippet.strip(), max_length=2000)
    else:
        raise AIValidationError("code_fix_snippet must be a string or null.")

    candidate_payload: dict[str, Any] = {
        "executive_summary": _sanitize_str(parsed.get("executive_summary"), max_length=600),
        "business_risk": _sanitize_str(parsed.get("business_risk"), max_length=500),
        "false_positive_prob": parsed.get("false_positive_prob"),
        "false_positive_reason": _sanitize_str(
            parsed.get("false_positive_reason"),
            max_length=300,
        ),
        "remediation_steps": sanitized_steps,
        "code_fix_snippet": sanitized_snippet,
        "triage_source": provider_name,
        "model_name": model_name,
        "language": inp.report_language,
    }

    try:
        result = AITriageResult.model_validate(candidate_payload)
    except ValidationError as exc:
        raise AIValidationError(f"AI output failed schema validation: {exc}") from exc

    # Cross-check EVERY mentioned CVE ID across all output fields against inp.cve_ids.
    allowed_cves = {cve.upper() for cve in inp.cve_ids}
    mentioned_cves: set[str] = set()
    mentioned_cves |= _extract_cves(result.executive_summary)
    mentioned_cves |= _extract_cves(result.business_risk)
    mentioned_cves |= _extract_cves(result.false_positive_reason)
    for step in result.remediation_steps:
        mentioned_cves |= _extract_cves(step)
    if result.code_fix_snippet is not None:
        mentioned_cves |= _extract_cves(result.code_fix_snippet)

    hallucinated = sorted(mentioned_cves - allowed_cves)
    if hallucinated:
        raise AIValidationError(
            f"Hallucinated CVE(s) detected: {', '.join(hallucinated)}",
        )

    return result
