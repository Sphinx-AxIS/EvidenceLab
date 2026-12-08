"""_run_harness watchdog: an inactivity timer (reset on every output line) governs the
LLM stages, with an absolute wall-clock cap as a backstop. The harness emits one line per
file as it finishes, so a slow-but-advancing run survives while a wedged one dies quickly.

subprocess.Popen is faked with stdout iterators that pace or withhold lines, so this
exercises the watchdog's timing logic without a harness, a model or real processes."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sphinx.plugins.sphinx_plugin_triage import run as R  # noqa: E402


class _FakeStdout:
    """Line-iterable stdout. Yields each of *lines* after *gap* seconds; when they run
    out, either reaches EOF or (block_forever) blocks as a wedged child would."""

    def __init__(self, lines, gap: float = 0.0, block_forever: bool = False):
        self._lines = list(lines)
        self._gap = gap
        self._block = block_forever
        self._i = 0

    def __iter__(self):
        return self

    def __next__(self):
        if self._i < len(self._lines):
            if self._gap:
                time.sleep(self._gap)
            ln = self._lines[self._i]
            self._i += 1
            return ln + "\n"
        if self._block:
            time.sleep(3600)  # a child that produces no further output
        raise StopIteration


class _FakeProc:
    def __init__(self, stdout: _FakeStdout, rc: int = 0):
        self.stdout = stdout
        self.returncode = rc
        self.terminated = False
        self.killed = False

    def wait(self, timeout=None):
        return self.returncode

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


def _patch(monkeypatch, proc):
    monkeypatch.setattr(R.subprocess, "Popen", lambda *a, **k: proc)


def test_watchdog_kills_a_stalled_stage(monkeypatch):
    proc = _FakeProc(_FakeStdout([], block_forever=True))
    _patch(monkeypatch, proc)
    logs: list[str] = []
    t0 = time.time()
    with pytest.raises(RuntimeError) as ei:
        R._run_harness(Path("."), "sweep", [], timeout=60, log_lines=logs, inactivity_timeout=1)
    assert "no output" in str(ei.value).lower()
    assert proc.terminated
    assert time.time() - t0 < 10  # fired on inactivity, not the 60s hard cap


def test_watchdog_lets_a_progressing_stage_finish(monkeypatch):
    # A line every 0.25s, each gap under the 2s inactivity window → never killed.
    proc = _FakeProc(_FakeStdout(["S0001 1/3", "S0002 2/3", "S0003 3/3"], gap=0.25))
    _patch(monkeypatch, proc)
    logs: list[str] = []
    R._run_harness(Path("."), "sweep", [], timeout=60, log_lines=logs, inactivity_timeout=2)
    assert any("3/3" in ln for ln in logs)
    assert not proc.terminated


def test_hard_cap_backstops_a_chatty_but_endless_stage(monkeypatch):
    # Continuous activity defeats the inactivity timer; only the hard cap can stop it.
    proc = _FakeProc(_FakeStdout(["tick"] * 100_000, gap=0.02))
    _patch(monkeypatch, proc)
    logs: list[str] = []
    with pytest.raises(RuntimeError) as ei:
        R._run_harness(Path("."), "sweep", [], timeout=1, log_lines=logs, inactivity_timeout=30)
    assert "hard cap" in str(ei.value).lower()
    assert proc.terminated


def test_nonzero_exit_raises_with_tail(monkeypatch):
    proc = _FakeProc(_FakeStdout(["traceback: boom"]), rc=3)
    _patch(monkeypatch, proc)
    logs: list[str] = []
    with pytest.raises(RuntimeError) as ei:
        R._run_harness(Path("."), "sweep", [], timeout=60, log_lines=logs)
    assert "exited 3" in str(ei.value)
    assert "boom" in str(ei.value)


def test_progress_callback_receives_output(monkeypatch):
    proc = _FakeProc(_FakeStdout(["S0001 1/1 done"]))
    _patch(monkeypatch, proc)
    monkeypatch.setattr(R, "_PROGRESS_THROTTLE_S", 0.0)  # don't wait to push the first line
    seen: list[str] = []
    R._run_harness(Path("."), "sweep", [], timeout=60, log_lines=[],
                   inactivity_timeout=5, progress_cb=seen.append)
    assert seen and "1/1" in seen[-1]
