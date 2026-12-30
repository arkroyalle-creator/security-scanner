"""Red-Team Vector 5: Stdout flood + timeout PGID kill with zero orphan grandchildren (§5.5)."""

import asyncio
import errno
import os
import sys
from pathlib import Path

import pytest

from scanner_worker.guardrails import (
    SubprocessOutputLimitError,
    SubprocessTimeoutError,
    run_safe_subprocess,
)


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno != errno.ESRCH
    # Check /proc/<pid>/stat on Linux to ensure a zombie doesn't count as alive.
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        content = stat_path.read_text(encoding="utf-8", errors="ignore")
        rparen = content.rfind(")")
        if rparen != -1 and len(content) > rparen + 2:
            state = content[rparen + 2]
            if state == "Z":
                return False
    return True


async def _wait_for_pid_death(pid: int, *, timeout_seconds: float = 2.0) -> bool:
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    while asyncio.get_running_loop().time() < deadline:
        if not _is_pid_alive(pid):
            return True
        await asyncio.sleep(0.05)
    return not _is_pid_alive(pid)


async def test_vector_05_stdout_zip_bomb_kills_entire_pgid_including_grandchild(
    tmp_path: Path,
) -> None:
    """Flooding stdout past max_output_bytes kills child AND grandchild via os.killpg(SIGKILL)."""
    pid_file = tmp_path / "grandchild_flood.pid"
    child_code = "\n".join([
        "import pathlib, subprocess, sys, time",
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])",
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')",
        "chunk = b'X' * 16384",
        "for _ in range(128):",
        "    sys.stdout.buffer.write(chunk)",
        "    sys.stdout.buffer.flush()",
        "time.sleep(10)",
    ])

    with pytest.raises(SubprocessOutputLimitError):
        await run_safe_subprocess(
            [sys.executable, "-c", child_code],
            timeout_seconds=10.0,
            max_output_bytes=32_768,
        )

    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert await _wait_for_pid_death(grandchild_pid), (
        f"Orphan grandchild PID {grandchild_pid} survived PGID kill!"
    )


async def test_vector_05_timeout_kills_entire_pgid_including_grandchild(
    tmp_path: Path,
) -> None:
    """Sleeping past timeout_seconds kills child AND grandchild via os.killpg(SIGKILL)."""
    pid_file = tmp_path / "grandchild_timeout.pid"
    child_code = (
        "import pathlib, subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8'); "
        "time.sleep(60)"
    )

    with pytest.raises(SubprocessTimeoutError):
        await run_safe_subprocess(
            [sys.executable, "-c", child_code],
            timeout_seconds=0.5,
            max_output_bytes=1_048_576,
        )

    assert pid_file.exists()
    grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert await _wait_for_pid_death(grandchild_pid), (
        f"Orphan grandchild PID {grandchild_pid} survived timeout PGID kill!"
    )
