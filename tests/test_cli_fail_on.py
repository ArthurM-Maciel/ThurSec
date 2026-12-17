"""`thursec run --fail-on SEVERITY`: código de saída para uso em CI."""

import pytest

from thursec import cli
from thursec.core.context import RunContext
from thursec.core.engine import Registry
from thursec.core.finding import Severity
from thursec.core.module import Category, Intensity, Module


def _mod(mid, sevs, boom=False, skip=False):
    class _M(Module):
        id = mid
        name = mid
        category = Category.RECON
        intensity = Intensity.INTRUSIVE if skip else Intensity.PASSIVE

        async def run(self, ctx: RunContext):
            if boom:
                raise RuntimeError("falhou de propósito")
            return [
                ctx.finding(self.id, f"achado {i}", s)
                for i, s in enumerate(sevs)
            ]

    return _M()


def _install(monkeypatch, *mods):
    def _fake_discover(self, package="thursec.modules"):
        for m in mods:
            self.register(m)
        return self

    monkeypatch.setattr(Registry, "discover", _fake_discover)


def _run(monkeypatch, sevs, *extra, **kw):
    _install(monkeypatch, _mod("test.fo", sevs, **kw))
    return cli.main(["run", "x.example", "-m", "test.fo", *extra])


@pytest.mark.parametrize(
    "sevs,limiar,rc",
    [
        ([Severity.CRITICAL], "critical", 1),
        ([Severity.HIGH], "critical", 0),
        ([Severity.HIGH], "high", 1),
        ([Severity.MEDIUM], "high", 0),
        ([Severity.INFO], "info", 1),
        ([], "info", 0),
        ([Severity.CRITICAL], "high", 1),  # inclusivo e acima do limiar
    ],
)
def test_limiar_inclusivo(monkeypatch, sevs, limiar, rc):
    assert _run(monkeypatch, sevs, "--fail-on", limiar) == rc


def test_sem_a_bandeira_o_rc_nao_muda(monkeypatch):
    assert _run(monkeypatch, [Severity.CRITICAL]) == 0


def test_case_insensitive(monkeypatch):
    assert _run(monkeypatch, [Severity.HIGH], "--fail-on", "HIGH") == 1
    assert _run(monkeypatch, [Severity.HIGH], "--fail-on", "High") == 1


def test_valor_invalido_e_erro_de_uso(monkeypatch, capsys):
    assert _run(monkeypatch, [Severity.INFO], "--fail-on", "bogus") == 2
    cap = capsys.readouterr()
    assert "bogus" in cap.err
    assert "Rodando" not in cap.out  # falha antes de rodar qualquer módulo


def test_erro_de_uso_e_achado_dao_2(monkeypatch):
    rc = _run(
        monkeypatch, [Severity.CRITICAL], "--fail-on", "low", "--opt", "semigual"
    )
    assert rc == 2


def test_modulo_com_erro_nao_reprova_e_mantem_aviso(monkeypatch, capsys):
    rc = _run(monkeypatch, [], "--fail-on", "info", boom=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert "ERRO" in out or "ERROR" in out
    assert "Reprovado" not in out


def test_modulo_pulado_nao_reprova_e_mantem_aviso(monkeypatch, capsys):
    # INTRUSIVE sem --confirm-intrusive e sem TTY: o engine pula o módulo.
    rc = _run(monkeypatch, [Severity.CRITICAL], "--fail-on", "info", skip=True)
    out = capsys.readouterr().out
    assert rc == 0
    assert "PULADO" in out or "SKIPPED" in out
    assert "Reprovado" not in out


def test_resumo_de_reprovacao_vai_para_stdout(monkeypatch, capsys):
    rc = _run(monkeypatch, [Severity.HIGH, Severity.CRITICAL], "--fail-on", "high")
    cap = capsys.readouterr()
    assert rc == 1
    assert "Reprovado: 2 achado(s) >= HIGH" in cap.out
    assert "Reprovado" not in cap.err


def test_conta_achados_colapsados(monkeypatch, capsys):
    """Fixado: o resumo conta report.collapsed(), como o 'Resumo:' acima."""
    mods = []
    for mid in ("test.a", "test.b"):
        class _M(Module):
            id = mid
            name = mid
            category = Category.RECON
            intensity = Intensity.PASSIVE

            async def run(self, ctx: RunContext):
                return [ctx.finding(self.id, "mesmo defeito", Severity.HIGH,
                                    metadata={"dedup_key": "k"})]

        mods.append(_M())
    _install(monkeypatch, *mods)
    rc = cli.main(["run", "x.example", "-m", "test.a", "-m", "test.b",
                   "--fail-on", "high"])
    assert rc == 1
    assert "Reprovado: 1 achado(s) >= HIGH" in capsys.readouterr().out


def test_output_e_escrito_antes_do_rc_1(monkeypatch, tmp_path):
    out = tmp_path / "x.json"
    rc = _run(monkeypatch, [Severity.CRITICAL], "--fail-on", "high", "-o", str(out))
    assert rc == 1
    assert out.exists() and out.read_text()


def test_store_e_escrito_antes_do_rc_1(monkeypatch, tmp_path):
    db = tmp_path / "s.db"
    rc = _run(monkeypatch, [Severity.CRITICAL], "--fail-on", "high",
              "--store", str(db))
    assert rc == 1
    assert db.exists()
