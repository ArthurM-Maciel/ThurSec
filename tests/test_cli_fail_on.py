"""Tests for `thursec run --fail-on SEVERITY` (exit 1 when a finding >= threshold)."""

import json

import pytest

from thursec import cli
from thursec.core.context import RunContext
from thursec.core.engine import Registry
from thursec.core.finding import Severity
from thursec.core.module import Category, Intensity, Module

RAN: list[str] = []


def _make_module(severities):
    class _FakeMod(Module):
        id = "test.fail_on"
        name = "fail-on fake"
        category = Category.RECON
        intensity = Intensity.PASSIVE

        async def run(self, ctx: RunContext):
            RAN.append(self.id)
            return [
                ctx.finding(self.id, f"achado {i}", sev)
                for i, sev in enumerate(severities)
            ]

    return _FakeMod()


def _install(monkeypatch, severities):
    RAN.clear()

    def _fake_discover(self, package="thursec.modules"):
        self.register(_make_module(severities))
        return self

    monkeypatch.setattr(Registry, "discover", _fake_discover)


def _run(*extra):
    return cli.main(["run", "echo.example", "-m", "test.fail_on", *extra])


@pytest.mark.parametrize(
    "severities, flag, expected",
    [
        ([Severity.CRITICAL], None, 0),
        ([Severity.MEDIUM], "high", 0),
        ([Severity.HIGH], "high", 1),
        ([Severity.CRITICAL], "high", 1),
        ([Severity.INFO], "low", 0),
        ([Severity.INFO], "info", 1),
        ([Severity.HIGH], "HIGH", 1),
        ([Severity.HIGH], "High", 1),
        ([], "info", 0),
    ],
)
def test_fail_on_exit_code(monkeypatch, severities, flag, expected):
    _install(monkeypatch, severities)
    extra = ["--fail-on", flag] if flag else []
    assert _run(*extra) == expected


def test_fail_on_prints_reason(monkeypatch, capsys):
    _install(monkeypatch, [Severity.HIGH, Severity.CRITICAL, Severity.LOW])
    assert _run("--fail-on", "high") == 1
    out = capsys.readouterr().out
    assert "2 achado(s) >= HIGH" in out or "2 finding(s) >= HIGH" in out


def test_no_reason_line_when_passing(monkeypatch, capsys):
    _install(monkeypatch, [Severity.LOW])
    assert _run("--fail-on", "high") == 0
    out = capsys.readouterr().out
    assert "Reprovado" not in out and "Failed:" not in out


def test_invalid_severity_exits_2_before_running_modules(monkeypatch, capsys):
    _install(monkeypatch, [Severity.CRITICAL])
    with pytest.raises(SystemExit) as exc:
        _run("--fail-on", "banana")
    assert exc.value.code == 2
    assert RAN == []
    assert "banana" in capsys.readouterr().err


def test_invalid_scope_wins_over_fail_on(monkeypatch, tmp_path):
    _install(monkeypatch, [Severity.CRITICAL])
    bad = tmp_path / "scope.yaml"
    bad.write_text("engagement: teste\n")  # faltam authorized_by e targets
    assert _run("--scope", str(bad), "--fail-on", "info") == 2
    assert RAN == []


def test_bad_opt_wins_over_fail_on(monkeypatch):
    _install(monkeypatch, [Severity.CRITICAL])
    assert _run("--opt", "bogus", "--fail-on", "info") == 2


def test_report_is_written_before_exit_1(monkeypatch, tmp_path):
    _install(monkeypatch, [Severity.CRITICAL])
    out = tmp_path / "relatorio.json"
    assert _run("--fail-on", "high", "--output", str(out)) == 1
    data = json.loads(out.read_text())
    assert [f["title"] for f in data["findings"]] == ["achado 0"]


def test_store_is_written_before_exit_1(monkeypatch, tmp_path):
    _install(monkeypatch, [Severity.CRITICAL])
    db = tmp_path / "store.db"
    assert _run("--fail-on", "high", "--store", str(db)) == 1
    assert db.exists()


def test_help_documents_flag_and_exit_codes(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["run", "--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--fail-on" in out
    for code in ("0 =", "1 =", "2 ="):
        assert code in out
