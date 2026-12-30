"""Tests for Build #11: Ollama v2, multilingual prompts/fallbacks, RTL PDF, and worker metrics."""

import json
import uuid
from collections.abc import AsyncIterator
from typing import Any, Literal

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from scanner_worker.ai import (
    AIProviderParseError,
    AIProviderUnavailableError,
    AITriageInput,
    AITriagePipeline,
    AITriageResult,
    BaseAIProvider,
    OllamaProvider,
    TwoTierAICache,
    build_deterministic_fallback,
    build_triage_messages,
    compute_semantic_cache_key,
    extract_json_object,
)
from scanner_worker.ai.base import ReportLanguage
from scanner_worker.config import get_worker_settings
from scanner_worker.db import (
    ai_triage_cache_table,
    create_worker_engine,
    create_worker_session_factory,
)
from scanner_worker.metrics import (
    KEY_AI_HALLUCINATION_REJECTIONS,
    KEY_AI_TRIAGE,
    KEY_PDF_FETCH_ATTEMPTS,
    KEY_PLUGIN_EXECUTIONS,
    KEY_SCAN_PHASE_COUNT,
    KEY_SCAN_PHASE_SUM,
    KEY_WORKER_HEARTBEATS,
    WorkerMetricsRecorder,
)


def _valid_triage_payload(*, lang: ReportLanguage = "en", extra_cve: str = "") -> str:
    if lang == "ckb":
        payload = {
            "executive_summary": (
                "خزمەتگوزاری HTTPS هێدەری Strict-Transport-Security (HSTS) نانێرێت "
                f"کە مەترسی داگرتنی پەیوەندی دروست دەکات.{extra_cve}"
            ),
            "business_risk": (
                "هێرشبەر دەتوانێت پەیوەندییە سەرەتاییەکان بپچڕێنێت و تۆکنی بەکارهێنەران بدزێت."
            ),
            "false_positive_prob": 0.05,
            "false_positive_reason": "لە وەڵامی سێرڤەردا ڕاستەوخۆ نەبوونی HSTS بینرا.",
            "remediation_steps": [
                "هێدەری Strict-Transport-Security لەسەر Nginx زیاد بکە.",
            ],
            "code_fix_snippet": (
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
            ),
        }
    else:
        payload = {
            "executive_summary": (
                "The HTTPS service omits HSTS headers, exposing users to protocol downgrade risk."
                f"{extra_cve}"
            ),
            "business_risk": (
                "Network attackers can intercept authentication cookies on unencrypted hits."
            ),
            "false_positive_prob": 0.05,
            "false_positive_reason": "Directly observed missing Strict-Transport-Security header.",
            "remediation_steps": [
                "Configure Strict-Transport-Security with max-age=31536000 on Nginx.",
            ],
            "code_fix_snippet": (
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
            ),
        }
    return json.dumps(payload, ensure_ascii=False)


class _RetryTestProvider(BaseAIProvider):
    provider_name: Literal["ollama", "gemini"] = "ollama"
    model_name = "qwen2.5:7b-instruct"

    def __init__(self, responses: list[str], *, available: bool = True) -> None:
        self._responses = responses
        self._available = available
        self.calls: list[tuple[str, str]] = []

    async def is_available(self) -> bool:
        return self._available

    async def generate_triage(self, system_prompt: str, user_prompt: str) -> str:
        idx = min(len(self.calls), len(self._responses) - 1)
        self.calls.append((system_prompt, user_prompt))
        return self._responses[idx]


@pytest.fixture
async def db_engine() -> AsyncIterator[AsyncEngine]:
    settings = get_worker_settings()
    engine = create_worker_engine(settings, use_null_pool=True)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session_factory(db_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return create_worker_session_factory(db_engine)


@pytest.fixture
async def live_redis() -> AsyncIterator[Redis]:
    settings = get_worker_settings()
    client: Redis = Redis.from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        yield client
    finally:
        await client.aclose()


# ---------------------------------------------------------------------------
# 1. OllamaProvider v2: Preflight, 30s Negative Cache, JSON Extraction & Options
# ---------------------------------------------------------------------------


def test_extract_json_object_handles_fences_stray_prose_and_rejects_invalid() -> None:
    clean = extract_json_object('{"a": 1, "b": "hello"}')
    assert clean == {"a": 1, "b": "hello"}

    fenced = extract_json_object('```json\n{"key": "val", "nested": {"x": 2}}\n```')
    assert fenced == {"key": "val", "nested": {"x": 2}}

    prosey = extract_json_object(
        'Sure! Here is the JSON response:\n{"executive_summary": "braces {inside} ok"}\nThanks!'
    )
    assert prosey == {"executive_summary": "braces {inside} ok"}

    for bad in ("", "no json here", "[1, 2, 3]", "{unterminated"):
        with pytest.raises(AIProviderParseError):
            extract_json_object(bad)


async def test_ollama_provider_preflight_checks_model_and_caches_negative_availability() -> None:
    now = [100.0]
    tags_hits = 0

    def _down_handler(request: httpx.Request) -> httpx.Response:
        nonlocal tags_hits
        tags_hits += 1
        raise httpx.ConnectError("connection refused")

    down_provider = OllamaProvider(
        base_url="http://host.docker.internal:11434",
        model_name="qwen2.5:7b-instruct",
        negative_cache_ttl_seconds=30.0,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_down_handler)),
        clock=lambda: now[0],
    )

    assert await down_provider.is_available() is False
    assert tags_hits == 1

    # Repeated calls inside 30s window hit negative cache without extra network requests.
    now[0] = 115.0
    assert await down_provider.is_available() is False
    assert await down_provider.check_available() is False
    assert tags_hits == 1

    # generate_triage also short-circuits with AIProviderUnavailableError while negatively cached.
    with pytest.raises(AIProviderUnavailableError):
        await down_provider.generate_triage("sys", "usr")

    # After 30s cooldown expires, preflight probes /api/tags again.
    now[0] = 131.0
    assert await down_provider.is_available() is False
    assert tags_hits == 2


async def test_ollama_provider_tags_match_and_chat_options_with_keep_alive() -> None:
    captured_payload: dict[str, Any] = {}
    triage_json = _valid_triage_payload(lang="ckb")

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(
                200,
                json={"models": [{"name": "qwen2.5:7b-instruct", "size": 4_700_000_000}]},
            )
        if request.url.path == "/api/chat":
            captured_payload.update(json.loads(request.content.decode("utf-8")))
            wrapped = f"Here is your triage JSON:\n```json\n{triage_json}\n```"
            return httpx.Response(200, json={"message": {"role": "assistant", "content": wrapped}})
        return httpx.Response(404)

    provider = OllamaProvider(
        base_url="http://host.docker.internal:11434",
        model_name="qwen2.5:7b-instruct",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler)),
    )

    assert await provider.is_available() is True
    raw = await provider.generate_triage("sys", "usr")
    assert json.loads(raw) == json.loads(triage_json)
    assert captured_payload["format"] == "json"
    assert captured_payload["stream"] is False
    assert captured_payload["keep_alive"] == "10m"
    assert captured_payload["options"] == {"temperature": 0.1, "num_predict": 900, "top_p": 0.9}


# ---------------------------------------------------------------------------
# 2. Multilingual Prompt Builder, Stack Sanitization & All 18+ Fallback Templates
# ---------------------------------------------------------------------------


def test_prompt_builder_sanitizes_tech_stack_and_builds_multilingual_messages() -> None:
    oversized_stack = [f"tech-{i}-{'x' * 50}" for i in range(15)]
    inp = AITriageInput(
        plugin_id="passive_http_hygiene",
        check_id="missing_hsts",
        title="Missing HSTS",
        severity="medium",
        asset_value="https://app.example.com",
        location="https://app.example.com/",
        tech_stack=tuple(oversized_stack),
        report_language="ckb",
    )

    assert len(inp.tech_stack) == 10
    assert all(len(item) <= 40 for item in inp.tech_stack)

    messages = build_triage_messages(
        inp,
        validation_feedback="Hallucinated CVE(s) detected: CVE-2025-99999",
    )
    assert len(messages) == 2
    assert messages[0]["role"] == "system"
    assert "Central Kurdish / Sorani (ckb)" in messages[0]["content"]
    assert "NEVER translate code or HTTP headers" in messages[0]["content"]
    assert "CORRECTION REQUIRED FROM PREVIOUS ATTEMPT" in messages[1]["content"]
    assert "CVE-2025-99999" in messages[1]["content"]


@pytest.mark.parametrize("lang", ["en", "ckb", "ar"])
@pytest.mark.parametrize(
    ("plugin_id", "check_id"),
    [
        ("passive_http_hygiene", "missing_hsts"),
        ("passive_http_hygiene", "missing_csp"),
        ("passive_http_hygiene", "missing_x_content_type_options"),
        ("passive_http_hygiene", "missing_clickjacking_protection"),
        ("passive_http_hygiene", "permissive_cors_credentials"),
        ("passive_http_hygiene", "wildcard_cors_root"),
        ("passive_http_hygiene", "insecure_cookie_flags"),
        ("passive_http_hygiene", "server_version_disclosure"),
        ("passive_http_hygiene", "missing_security_txt"),
        ("dns_hygiene", "missing_spf"),
        ("dns_hygiene", "permissive_spf_all"),
        ("dns_hygiene", "missing_dmarc"),
        ("dns_hygiene", "weak_dmarc_policy"),
        ("dns_hygiene", "missing_caa"),
        ("api_security", "exposed_openapi_spec"),
        ("api_security", "exposed_git_head"),
        ("api_security", "exposed_env_file"),
        ("api_security", "cors_reflected_origin_credentials"),
        ("future_plugin", "generic_check"),
    ],
)
def test_all_18_plus_fallback_templates_validate_across_en_ckb_ar(
    lang: ReportLanguage,
    plugin_id: str,
    check_id: str,
) -> None:
    inp = AITriageInput(
        plugin_id=plugin_id,
        check_id=check_id,
        title=f"Finding for {check_id}",
        severity="high",
        asset_value="https://app.example.com",
        location="https://app.example.com/",
        report_language=lang,
    )
    res = build_deterministic_fallback(inp)
    assert isinstance(res, AITriageResult)
    assert res.triage_source == "deterministic_fallback"
    assert len(res.executive_summary) >= 30
    assert len(res.business_risk) >= 20
    assert len(res.remediation_steps) >= 1
    if res.code_fix_snippet is not None:
        # Code fix snippets MUST remain strictly ASCII across all languages.
        assert res.code_fix_snippet.isascii()


# ---------------------------------------------------------------------------
# 3. Pipeline Telemetry Bridge, origin_org_id Tagging & WorkerMetricsRecorder
# ---------------------------------------------------------------------------


async def test_pipeline_emits_worker_metrics_and_tags_origin_org_id(
    session_factory: async_sessionmaker[AsyncSession],
    live_redis: Redis,
) -> None:
    org_id = uuid.uuid4()
    unique_tech = (f"nginx-{uuid.uuid4().hex[:8]}",)
    inp = AITriageInput(
        plugin_id="passive_http_hygiene",
        check_id="missing_hsts",
        title="Missing HSTS",
        severity="medium",
        asset_value="https://app.example.com",
        location="https://app.example.com/",
        tech_stack=unique_tech,
        report_language="ckb",
    )
    cache_key = compute_semantic_cache_key(inp)
    redis_cache_key = f"ai:cache:{cache_key}"

    metrics = WorkerMetricsRecorder(live_redis)
    provider = _RetryTestProvider([
        _valid_triage_payload(lang="ckb", extra_cve=" CVE-2025-11111"),
        _valid_triage_payload(lang="ckb"),
    ])
    pipeline = AITriagePipeline(
        cache=TwoTierAICache(redis_client=live_redis, ttl_seconds=600),
        provider=provider,
        metrics=metrics,
    )

    try:
        # Capture baseline counters before test.
        rej_before = int(
            (await live_redis.hget(KEY_AI_HALLUCINATION_REJECTIONS, "ollama")) or "0"  # type: ignore[misc]
        )
        ollama_before = int(
            (await live_redis.hget(KEY_AI_TRIAGE, "ollama|ckb")) or "0"  # type: ignore[misc]
        )
        l1_before = int(
            (await live_redis.hget(KEY_AI_TRIAGE, "cache_l1|ckb")) or "0"  # type: ignore[misc]
        )
        l2_before = int(
            (await live_redis.hget(KEY_AI_TRIAGE, "cache_l2|ckb")) or "0"  # type: ignore[misc]
        )

        # Call 1: Attempt 1 hallucinates -> rejection +1; Attempt 2 succeeds -> ollama|ckb +1
        async with session_factory() as session:
            first = await pipeline.triage_finding(session, inp, origin_org_id=org_id)
            await session.commit()
            stored_json = await session.scalar(
                select(ai_triage_cache_table.c.response_json).where(
                    ai_triage_cache_table.c.cache_key == cache_key,
                )
            )

        assert first.triage_source == "ollama"
        assert isinstance(stored_json, dict)
        assert stored_json.get("origin_org_id") == str(org_id)

        # Call 2: L1 cache hit -> cache_l1|ckb +1
        async with session_factory() as session:
            second = await pipeline.triage_finding(session, inp, origin_org_id=org_id)
        assert second.triage_source == "cache"

        # Call 3: Evict L1 -> L2 Postgres hit -> cache_l2|ckb +1
        await live_redis.delete(redis_cache_key)
        async with session_factory() as session:
            third = await pipeline.triage_finding(session, inp, origin_org_id=org_id)
            await session.commit()
        assert third.triage_source == "cache"

        rej_after = await live_redis.hget(KEY_AI_HALLUCINATION_REJECTIONS, "ollama")  # type: ignore[misc]
        ollama_after = await live_redis.hget(KEY_AI_TRIAGE, "ollama|ckb")  # type: ignore[misc]
        l1_after = await live_redis.hget(KEY_AI_TRIAGE, "cache_l1|ckb")  # type: ignore[misc]
        l2_after = await live_redis.hget(KEY_AI_TRIAGE, "cache_l2|ckb")  # type: ignore[misc]

        assert int(rej_after or "0") == rej_before + 1
        assert int(ollama_after or "0") == ollama_before + 1
        assert int(l1_after or "0") == l1_before + 1
        assert int(l2_after or "0") == l2_before + 1

        # Exercise remaining WorkerMetricsRecorder helpers cleanly.
        await metrics.record_phase_duration("scan", 0.25)
        await metrics.record_plugin_execution("passive_http_hygiene", "ok")
        await metrics.record_heartbeat("test-job-hb")
        phase_sum = await live_redis.hget(KEY_SCAN_PHASE_SUM, "scan")  # type: ignore[misc]
        phase_cnt = await live_redis.hget(KEY_SCAN_PHASE_COUNT, "scan")  # type: ignore[misc]
        plugin_cnt = await live_redis.hget(KEY_PLUGIN_EXECUTIONS, "passive_http_hygiene|ok")  # type: ignore[misc]
        assert phase_sum is not None
        assert phase_cnt is not None
        assert plugin_cnt is not None
        assert await live_redis.zcard(KEY_WORKER_HEARTBEATS) >= 1
        await metrics.clear_heartbeat("test-job-hb")
        # Keep KEY_PDF_FETCH_ATTEMPTS at 0 in live Redis (never pollute SLO 0 counter).
        assert int((await live_redis.get(KEY_PDF_FETCH_ATTEMPTS)) or "0") == 0
    finally:
        await live_redis.delete(redis_cache_key)
        async with session_factory() as cleanup:
            await cleanup.execute(
                delete(ai_triage_cache_table).where(ai_triage_cache_table.c.cache_key == cache_key)
            )
            await cleanup.commit()
