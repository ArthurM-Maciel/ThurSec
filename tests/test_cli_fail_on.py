"""Tests for `thursec run --fail-on SEVERITY` (exit 1 at or above a threshold)."""

import json

import pytest

from thursec import cli
from thursec.core.engine import Registry
from thursec.core.finding import Severity
from thursec.core.module import Category, Intensity, Module

_ran: list[str] = []


def _make(severities, dedup=False):
    class _Fake(Module):
        id = "test.fail_on"
        name = "fail-on fake"
        category = Category.RECON
        intensity = Intensity.PASSIVE

        async def run(self, ctx):
            _ran.append(self.id)
            out = []
            for i, sev in enumerate(severities):
                meta = {"dedup_key": "same"} if dedup else {}
                out.append(ctx.finding(self.id, f"f{i}", sev, metadata=meta))
            return out

    return _Fake()


def _install(monkeypatch, *mods):
    _ran.clear()

    def _fake_discover(self, package="thursec.modules"):
        for m in mods:
            self.register(m)
        return self

    monkeypatch.setattr(Registry, "discover", _fake_discover)


def _run(*extra, lang="en"):
    return cli.main(["--lang", lang, "run", "x.example", "-m", "test.fail_on", *extra])


LEVELS = ["info", "low", "medium", "high", "critical"]


@pytest.mark.parametrize("threshold", LEVELS)
@pytest.mark.parametrize("sev", list(Severity))
def test_threshold_boundaries(monkeypatch, capsys, threshold, sev):
    _install(monkeypatch, _make([sev]))
    expected = 1 if sev >= Severity[threshold.upper()] else 0
    assert _run("--fail-on", threshold) == expected


def test_without_flag_critical_still_exits_0(monkeypatch):
    _install(monkeypatch, _make([Severity.CRITICAL]))
    assert _run() == 0


def test_invalid_value_is_usage_error_and_no_module_runs(monkeypatch):
    _install(monkeypatch, _make([Severity.CRITICAL]))
    with pytest.raises(SystemExit) as exc:
        _run("--fail-on", "banana")
    assert exc.value.code == 2
    assert _ran == []


def test_uppercase_accepted(monkeypatch):
    _install(monkeypatch, _make([Severity.HIGH]))
    assert _run("--fail-on", "HIGH") == 1


def test_output_is_written_even_when_failing(monkeypatch, tmp_path):
    _install(monkeypatch, _make([Severity.HIGH]))
    out = tmp_path / "r.json"
    assert _run("--fail-on", "high", "--output", str(out)) == 1
    assert json.loads(out.read_text())["findings"]


def test_store_is_written_even_when_failing(monkeypatch, tmp_path):
    _install(monkeypatch, _make([Severity.HIGH]))
    db = tmp_path / "s.db"
    assert _run("--fail-on", "high", "--store", str(db)) == 1
    assert db.exists()


def test_stderr_message_on_failure(monkeypatch, capsys):
    _install(monkeypatch, _make([Severity.HIGH, Severity.CRITICAL]))
    assert _run("--fail-on", "high") == 1
    assert "failed: 2 finding(s) >= HIGH" in capsys.readouterr().err


def test_collapsed_findings_count_once(monkeypatch, capsys):
    _install(monkeypatch, _make([Severity.HIGH, Severity.HIGH], dedup=True))
    assert _run("--fail-on", "high") == 1
    assert "failed: 1 finding(s) >= HIGH" in capsys.readouterr().err


def test_usage_error_wins_over_threshold(monkeypatch):
    _install(monkeypatch, _make([Severity.CRITICAL]))
    assert _run("--fail-on", "info", "--opt", "bogus") == 2


def test_exceeds_threshold_pure_helper():
    assert cli._exceeds_threshold([], "info") == 0
    assert cli._exceeds_threshold([], None) == 0
