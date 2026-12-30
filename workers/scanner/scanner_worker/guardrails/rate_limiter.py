"""Adaptive WAF-safe per-host HTTP rate limiter with bounded Retry-After backoff (§7.3)."""

import asyncio
import math
import time
from collections.abc import Awaitable, Callable

from scanner_worker.logging import get_logger

logger = get_logger(__name__)

DEFAULT_RPS_STEPS: tuple[float, ...] = (15.0, 5.0, 2.0)
DEFAULT_CONSECUTIVE_429_THRESHOLD = 5
DEFAULT_MAX_RETRY_AFTER_SECONDS = 15.0


class WafThrottlingAbortError(RuntimeError):
    """Raised when a target keeps returning HTTP 429 at the lowest allowed scan RPS."""

    def __init__(
        self,
        *,
        host: str,
        current_rps: float,
        consecutive_429: int,
        message: str,
    ) -> None:
        super().__init__(message)
        self.host = host
        self.current_rps = current_rps
        self.consecutive_429 = consecutive_429
        self.message = message


def _parse_bounded_retry_after(
    retry_after_header: str | None,
    *,
    max_seconds: float,
) -> float:
    """Parse numeric Retry-After header and clamp to [0.0, max_seconds] (anti-tarpit)."""
    if retry_after_header is None:
        return 0.0
    stripped = retry_after_header.strip()
    if not stripped:
        return 0.0
    try:
        parsed = float(stripped)
    except ValueError:
        return 0.0
    if not math.isfinite(parsed) or parsed <= 0.0:
        return 0.0
    return min(parsed, max_seconds)


class AdaptiveWafRateLimiter:
    """Async per-host HTTP pacer stepping down 15 -> 5 -> 2 RPS on repeated 429s (§7.3)."""

    def __init__(
        self,
        *,
        host: str = "target",
        rps_steps: tuple[float, ...] = DEFAULT_RPS_STEPS,
        consecutive_429_threshold: int = DEFAULT_CONSECUTIVE_429_THRESHOLD,
        max_retry_after_seconds: float = DEFAULT_MAX_RETRY_AFTER_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        if not rps_steps or any(step <= 0.0 or not math.isfinite(step) for step in rps_steps):
            raise ValueError("rps_steps must contain at least one positive finite float.")
        if consecutive_429_threshold < 1:
            raise ValueError("consecutive_429_threshold must be >= 1.")
        if max_retry_after_seconds < 0.0 or not math.isfinite(max_retry_after_seconds):
            raise ValueError("max_retry_after_seconds must be a finite non-negative float.")

        self._host = host
        self._rps_steps = tuple(float(step) for step in rps_steps)
        self._step_index = 0
        self._consecutive_429_threshold = consecutive_429_threshold
        self._max_retry_after_seconds = max_retry_after_seconds
        self._clock = clock
        self._sleeper = sleeper

        self._consecutive_429 = 0
        self._next_allowed_at: float | None = None
        self._cooldown_until: float = 0.0
        self._lock = asyncio.Lock()

    @property
    def host(self) -> str:
        """Target hostname governed by this limiter."""
        return self._host

    @property
    def current_rps(self) -> float:
        """Current effective requests-per-second pacing ceiling."""
        return self._rps_steps[self._step_index]

    @property
    def consecutive_429(self) -> int:
        """Current streak of consecutive HTTP 429 responses at this step."""
        return self._consecutive_429

    @property
    def cooldown_until(self) -> float:
        """Monotonic timestamp until which Retry-After backoff applies."""
        return self._cooldown_until

    async def acquire(self) -> None:
        """Wait for the next permitted request slot (honoring RPS interval and Retry-After)."""
        async with self._lock:
            now = self._clock()
            scheduled = now
            if self._next_allowed_at is not None and self._next_allowed_at > scheduled:
                scheduled = self._next_allowed_at
            if self._cooldown_until > scheduled:
                scheduled = self._cooldown_until

            wait_seconds = scheduled - now
            if wait_seconds > 0.0:
                await self._sleeper(wait_seconds)

            after = self._clock()
            base_time = max(scheduled, after)
            self._next_allowed_at = base_time + (1.0 / self.current_rps)

    def record_response(
        self,
        status_code: int,
        retry_after_header: str | None = None,
    ) -> float:
        """Update backoff ladder from an HTTP response status and optional Retry-After header."""
        if status_code != 429:
            self._consecutive_429 = 0
            return self.current_rps

        bounded_delay = _parse_bounded_retry_after(
            retry_after_header,
            max_seconds=self._max_retry_after_seconds,
        )
        if bounded_delay > 0.0:
            now = self._clock()
            self._cooldown_until = max(self._cooldown_until, now + bounded_delay)

        self._consecutive_429 += 1
        if self._consecutive_429 < self._consecutive_429_threshold:
            return self.current_rps

        if self._step_index + 1 < len(self._rps_steps):
            previous_rps = self.current_rps
            self._step_index += 1
            self._consecutive_429 = 0
            logger.warning(
                "waf_rate_limit_stepdown",
                host=self._host,
                previous_rps=previous_rps,
                new_rps=self.current_rps,
            )
            return self.current_rps

        logger.warning(
            "waf_rate_limit_abort",
            host=self._host,
            current_rps=self.current_rps,
            consecutive_429=self._consecutive_429,
        )
        raise WafThrottlingAbortError(
            host=self._host,
            current_rps=self.current_rps,
            consecutive_429=self._consecutive_429,
            message=(
                f"Target '{self._host}' returned {self._consecutive_429} consecutive HTTP 429 "
                f"responses at minimum rate {self.current_rps:.1f} RPS; aborting HTTP probes."
            ),
        )
