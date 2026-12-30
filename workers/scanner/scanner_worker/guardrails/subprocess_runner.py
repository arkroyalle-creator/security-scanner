"""Safe subprocess runner enforcing no-shell, PGID timeout kill, and output caps (INV-07)."""

import asyncio
import contextlib
import os
import signal
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from scanner_worker.logging import get_logger

logger = get_logger(__name__)

_READ_CHUNK_BYTES = 65_536


class InvalidSubprocessArgError(ValueError):
    """Raised when subprocess argv is empty, blank, or contains NUL bytes."""


class SubprocessTimeoutError(RuntimeError):
    """Raised when a subprocess exceeds its wall-clock budget and its PGID is killed."""


class SubprocessOutputLimitError(RuntimeError):
    """Raised when combined stdout + stderr exceeds max_output_bytes and its PGID is killed."""


@dataclass(frozen=True)
class SubprocessResult:
    """Bounded capture of a completed subprocess execution."""

    argv: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    duration_ms: int


def _kill_process_group(pid: int) -> None:
    """Terminate the entire child process group cleanly (SIGKILL)."""
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


async def _close_transport(proc: asyncio.subprocess.Process) -> None:
    """Close underlying asyncio subprocess transport before event loop teardown."""
    transport = getattr(proc, "_transport", None)
    if transport is not None:
        with contextlib.suppress(Exception):
            transport.close()
        await asyncio.sleep(0)


async def _terminate_and_reap(proc: asyncio.subprocess.Process) -> None:
    _kill_process_group(proc.pid)
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.kill()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(proc.wait(), timeout=2.0)
    await _close_transport(proc)


async def run_safe_subprocess(
    argv: Sequence[str],
    *,
    timeout_seconds: float = 60.0,
    max_output_bytes: int = 10_485_760,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> SubprocessResult:
    """Execute argv without a shell, enforcing strict PGID timeout and combined output caps."""
    if not argv:
        raise InvalidSubprocessArgError("Subprocess argv must not be empty.")
    if timeout_seconds <= 0:
        raise InvalidSubprocessArgError("timeout_seconds must be positive.")
    if max_output_bytes <= 0:
        raise InvalidSubprocessArgError("max_output_bytes must be positive.")

    argv_tuple = tuple(argv)
    if not argv_tuple[0] or not argv_tuple[0].strip():
        raise InvalidSubprocessArgError("Subprocess executable must not be blank.")
    for idx, arg in enumerate(argv_tuple):
        if "\x00" in arg:
            raise InvalidSubprocessArgError(f"Subprocess argv[{idx}] contains forbidden NUL byte.")

    started = time.perf_counter()
    proc = await asyncio.create_subprocess_exec(
        *argv_tuple,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
        env=dict(env) if env is not None else None,
        cwd=str(cwd) if cwd is not None else None,
    )

    stdout_buf = bytearray()
    stderr_buf = bytearray()
    total_bytes = 0

    async def _drain_stream(
        stream: asyncio.StreamReader | None,
        target: bytearray,
    ) -> None:
        nonlocal total_bytes
        if stream is None:
            return
        while True:
            chunk = await stream.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > max_output_bytes:
                raise SubprocessOutputLimitError(
                    f"Subprocess output exceeded {max_output_bytes} byte limit.",
                )
            target.extend(chunk)

    async def _communicate_capped() -> int:
        out_task = asyncio.create_task(_drain_stream(proc.stdout, stdout_buf))
        err_task = asyncio.create_task(_drain_stream(proc.stderr, stderr_buf))
        try:
            await asyncio.gather(out_task, err_task)
        except BaseException:
            for task in (out_task, err_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(out_task, err_task, return_exceptions=True)
            raise
        return await proc.wait()

    try:
        returncode = await asyncio.wait_for(_communicate_capped(), timeout=timeout_seconds)
    except TimeoutError as exc:
        await _terminate_and_reap(proc)
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning(
            "subprocess_timeout_killed",
            executable=Path(argv_tuple[0]).name,
            timeout_seconds=timeout_seconds,
            duration_ms=duration_ms,
        )
        raise SubprocessTimeoutError(
            f"Subprocess '{Path(argv_tuple[0]).name}' timed out after {timeout_seconds:.2f}s.",
        ) from exc
    except SubprocessOutputLimitError:
        await _terminate_and_reap(proc)
        duration_ms = max(0, int((time.perf_counter() - started) * 1000))
        logger.warning(
            "subprocess_output_limit_killed",
            executable=Path(argv_tuple[0]).name,
            max_output_bytes=max_output_bytes,
            duration_ms=duration_ms,
        )
        raise
    finally:
        await _close_transport(proc)

    duration_ms = max(0, int((time.perf_counter() - started) * 1000))
    logger.info(
        "subprocess_completed",
        executable=Path(argv_tuple[0]).name,
        returncode=returncode,
        duration_ms=duration_ms,
        stdout_bytes=len(stdout_buf),
    )
    return SubprocessResult(
        argv=argv_tuple,
        returncode=returncode,
        stdout=bytes(stdout_buf),
        stderr=bytes(stderr_buf),
        duration_ms=duration_ms,
    )


run_bounded_subprocess = run_safe_subprocess
