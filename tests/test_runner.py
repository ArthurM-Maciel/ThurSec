"""CommandRunner must not leave the tool's children running (issue #57)."""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from thursec.core.runner import CommandRunner

# Spawns a grandchild `sleep`, records its pid in argv[1], then waits on it.
_SPAWNER = (
    "import subprocess, sys, time\n"
    "p = subprocess.Popen(['sleep', '300'])\n"
    "open(sys.argv[1], 'w').write(str(p.pid))\n"
    "p.wait()\n"
)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] != "Z"  # zombie counts as dead


async def _wait_for_pid(pidfile: Path, timeout: float = 10.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pidfile.exists() and pidfile.read_text():
            return int(pidfile.read_text())
        await asyncio.sleep(0.02)
    raise AssertionError("grandchild pid never appeared")


async def _assert_dead(pid: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _alive(pid):
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"grandchild {pid} still alive")


@pytest.fixture
def grandchildren() -> Iterator[list[int]]:
    pids: list[int] = []
    yield pids
    for pid in pids:  # never leak a sleeper out of the test, even on failure
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


async def test_timeout_kills_grandchild(tmp_path: Path, grandchildren: list[int]) -> None:
    pidfile = tmp_path / "pid"
    runner = CommandRunner()
    task = asyncio.create_task(
        runner.run([sys.executable, "-c", _SPAWNER, str(pidfile)], timeout=1.0)
    )
    grandchildren.append(await _wait_for_pid(pidfile))
    result = await task
    assert result.timed_out
    await _assert_dead(grandchildren[0])


async def test_cancel_kills_grandchild_and_propagates(
    tmp_path: Path, grandchildren: list[int]
) -> None:
    pidfile = tmp_path / "pid"
    runner = CommandRunner()
    task = asyncio.create_task(
        runner.run([sys.executable, "-c", _SPAWNER, str(pidfile)], timeout=60.0)
    )
    grandchildren.append(await _wait_for_pid(pidfile))
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await _assert_dead(grandchildren[0])


async def test_happy_path_returns_output() -> None:
    result = await CommandRunner().run(
        [sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"]
    )
    assert result.stdout.strip() == "out"
    assert result.stderr.strip() == "err"
    assert result.returncode == 3
    assert not result.timed_out


async def test_happy_path_input_text() -> None:
    result = await CommandRunner().run(
        [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"],
        input_text="abc",
    )
    assert result.ok
    assert result.stdout.strip() == "ABC"


async def test_already_exited_process_does_not_explode() -> None:
    # Exits immediately; the timeout path must tolerate a dead process group.
    result = await CommandRunner().run([sys.executable, "-c", "pass"], timeout=5.0)
    assert result.ok


async def test_timeout_after_process_already_dead_is_tolerated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Force the timeout branch, then have the process be gone already.
    async def fake_wait_for(coro: object, timeout: float) -> None:
        close = getattr(coro, "close", None)
        if close:
            close()
        await asyncio.sleep(0.3)  # let the short-lived child exit
        raise TimeoutError

    monkeypatch.setattr(asyncio, "wait_for", fake_wait_for)
    result = await CommandRunner().run([sys.executable, "-c", "pass"], timeout=1.0)
    assert result.timed_out
