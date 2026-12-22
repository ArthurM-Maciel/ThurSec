"""`Report.to_sarif()` e `-o x.sarif`: formato, mapeamento, vazamento, schema."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft4Validator

from tests.support.credenciais import GERADORES
from tests.support.materializar import materializar
from thursec import cli
from thursec.core.engine import Engine, Registry
from thursec.core.finding import Finding, Severity
from thursec.core.i18n import get_lang, set_lang
from thursec.core.report import SARIF_LEVELS, Report

SUPPORT = Path(__file__).parent / "support"
CASE = Path(__file__).parent / "corpus" / "cases" / "segredo-aws-env"
GOLDEN = Path(__file__).parent / "corpus" / "sarif" / "segredo-aws-env.sarif.json"
SCHEMA = json.loads((SUPPORT / "sarif-schema-2.1.0.json").read_text())


@pytest.fixture(autouse=True)
def _pt():
    previous = get_lang()
    set_lang("pt")
    yield
    set_lang(previous)


def _valida(doc: dict) -> None:
    erros = sorted(Draft4Validator(SCHEMA).iter_errors(doc), key=str)
    assert not erros, "\n".join(e.message for e in erros)


def _scan_caso(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Report, list[str]]:
    spec = yaml.safe_load((CASE / "manifest.yaml").read_text())
    materializar(CASE, spec, tmp_path / "alvo")
    segredos = [
        GERADORES[str(especie)](f"{spec['name']}-{token}")
        for token, especie in spec["materialize"].items()
    ]
    # Alvo relativo ao diretório temporário: o fingerprint inclui o alvo, e um
    # caminho de tmp aleatório o tornaria instável.
    monkeypatch.chdir(tmp_path)
    registry = Registry().discover()
    module = registry.get("deps_secrets.secret_scan")
    assert module is not None
    result = asyncio.run(Engine(registry).run_module(module, "alvo"))
    assert result.ok
    report = Report(engagement="corpus")
    report.add(result.findings)
    return report, segredos


def test_corpus_segredo_aws_env_bate_com_o_esperado(tmp_path, monkeypatch):
    report, segredos = _scan_caso(tmp_path, monkeypatch)
    saida = report.to_sarif()
    doc = json.loads(saida)
    assert doc == json.loads(GOLDEN.read_text())
    _valida(doc)
    # O valor materializado nunca aparece na saída.
    for segredo in segredos:
        assert segredo not in saida
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in doc["runs"][0]["results"]
    }
    assert uris == {".env"}


def test_todo_nivel_de_severity_tem_mapeamento():
    assert set(SARIF_LEVELS) == set(Severity)
    assert {s.name: SARIF_LEVELS[s] for s in Severity} == {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFO": "note",
    }


def test_relatorio_vazio_e_valido():
    doc = json.loads(Report().to_sarif())
    assert doc["version"] == "2.1.0"
    assert doc["$schema"]
    assert doc["runs"][0]["results"] == []
    _valida(doc)


def test_achado_sem_arquivo_nao_tem_locations():
    f = Finding(
        module="config_audit.tls_headers",
        target="host.example.com",
        title="Cabeçalho ausente",
        severity=Severity.MEDIUM,
        description="Falta HSTS.",
        recommendation="Envie Strict-Transport-Security.",
    )
    report = Report()
    report.add([f])
    doc = json.loads(report.to_sarif())
    _valida(doc)
    r = doc["runs"][0]["results"][0]
    assert "locations" not in r
    assert r["ruleId"] == "config_audit.tls_headers"
    assert r["level"] == "warning"
    assert r["message"]["text"] == "Cabeçalho ausente\n\nFalta HSTS."
    assert r["partialFingerprints"]["thursec/fingerprint/v1"] == f.fingerprint
    assert r["properties"]["target"] == "host.example.com"
    assert r["properties"]["recommendation"] == "Envie Strict-Transport-Security."


def test_arquivo_sem_linha_so_tem_artifact_location():
    f = Finding("m.x", "t", "T", Severity.LOW, metadata={"file": "a/b.txt"})
    report = Report()
    report.add([f])
    doc = json.loads(report.to_sarif())
    _valida(doc)
    assert doc["runs"][0]["results"][0]["locations"] == [
        {"physicalLocation": {"artifactLocation": {"uri": "a/b.txt"}}}
    ]


@pytest.mark.parametrize(
    "bruto,uri",
    [
        ("./src/app.py", "src/app.py"),
        ("/etc/passwd", None),
        ("../fora.txt", None),
        ("a/../../b", None),
        ("file:///x/y", None),
        ("C:\\Users\\x\\a.py", None),
    ],
)
def test_uri_nunca_e_absoluta_nem_sai_da_raiz(bruto, uri):
    f = Finding("m.x", "t", "T", Severity.LOW, metadata={"file": bruto, "line": 3})
    report = Report()
    report.add([f])
    r = json.loads(report.to_sarif())["runs"][0]["results"][0]
    if uri is None:
        assert "locations" not in r
    else:
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == uri
        assert loc["region"] == {"startLine": 3}


def test_regras_sem_duplicata_e_ruleid_estavel():
    fs = [
        Finding("m.x", "t1", "A", Severity.HIGH, metadata={"rule": "R1", "file": "a", "line": 1}),
        Finding("m.x", "t2", "B", Severity.HIGH, metadata={"rule": "R1", "file": "b", "line": 2}),
        Finding("m.x", "t3", "C", Severity.LOW),
    ]
    report = Report()
    report.add(fs)
    doc = json.loads(report.to_sarif())
    _valida(doc)
    ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
    assert sorted(ids) == ["m.x", "m.x/R1"]
    assert len(ids) == len(set(ids))


def test_ruleid_independe_de_idioma():
    f = Finding("m.x", "t", "T", Severity.LOW, metadata={"rule": "R"})
    report = Report()
    report.add([f])
    set_lang("pt")
    pt = json.loads(report.to_sarif())["runs"][0]["results"][0]["ruleId"]
    set_lang("en")
    en = json.loads(report.to_sarif())["runs"][0]["results"][0]["ruleId"]
    assert pt == en == "m.x/R"


def test_saida_deterministica():
    f = Finding("m.x", "t", "T", Severity.LOW)
    report = Report()
    report.add([f])
    assert report.to_sarif() == report.to_sarif()


def test_cli_escreve_sarif(tmp_path):
    report = Report()
    report.add([Finding("m.x", "t", "T", Severity.HIGH, metadata={"file": "a.py", "line": 7})])
    destino = tmp_path / "x.sarif"
    cli._write_report(report, destino)
    doc = json.loads(destino.read_text())
    _valida(doc)
    assert doc["runs"][0]["results"][0]["level"] == "error"


def test_cli_extensao_desconhecida_cita_sarif(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli._write_report(Report(), tmp_path / "x.xyz")
    assert ".sarif" in str(exc.value)


# --- defesas levantadas pelo Adversário no PR #52 --------------------------
def _uri_de(bruto: str):
    f = Finding("m.x", "t", "T", Severity.LOW, metadata={"file": bruto, "line": 1})
    report = Report()
    report.add([f])
    r = json.loads(report.to_sarif())["runs"][0]["results"][0]
    if "locations" not in r:
        return None
    return r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


def test_barra_invertida_so_separa_onde_ela_separa():
    """Em POSIX, ``bs\\x.env`` é UM arquivo, não ``bs/x.env``.

    A normalização cega inventava um diretório que não existe, e quem abrisse o
    relatório procuraria um caminho inexistente.
    """
    if os.name == "nt":
        assert _uri_de("bs\\x.env") == "bs/x.env"
    else:
        assert _uri_de("bs\\x.env") == "bs%5Cx.env"


def test_nome_com_dois_pontos_mantem_a_localizacao():
    """``c:x.env`` em POSIX é nome de arquivo, não unidade do Windows."""
    if os.name != "nt":
        assert _uri_de("c:x.env") == "c%3Ax.env"
    # O absoluto de verdade some nas duas plataformas.
    assert _uri_de("C:\\Users\\x\\a.py") is None


def test_uri_e_percent_encoded():
    """Sem encodar, ``#`` e ``?`` truncam a uri no leitor."""
    assert _uri_de("a#b.py") == "a%23b.py"
    assert _uri_de("a?b.py") == "a%3Fb.py"
    # E um ``%2e%2e`` literal no nome não pode voltar a ser ``..`` ao decodificar.
    assert _uri_de("%2e%2e/x.py") == "%252e%252e/x.py"


def test_ruleid_ignora_regra_que_nao_e_texto():
    """``rule`` vindo como dict punha a repr do objeto dentro do ruleId."""
    for ruim in ({"a": 1}, [1, 2], 0, "", "   "):
        f = Finding("m.x", "t", "T", Severity.LOW, metadata={"rule": ruim})
        report = Report()
        report.add([f])
        doc = json.loads(report.to_sarif())
        _valida(doc)
        assert doc["runs"][0]["results"][0]["ruleId"] == "m.x"


def test_texto_hostil_nao_quebra_o_json():
    """NUL, surrogate solto e campo gigante vêm do arquivo varrido, não de nós."""
    f = Finding(
        "m.x",
        "t",
        "T\x00itulo",
        Severity.LOW,
        description="\ud800 solto",
        evidence="x" * 50_000,
    )
    report = Report()
    report.add([f])
    saida = report.to_sarif()
    doc = json.loads(saida)  # precisa ser JSON válido
    _valida(doc)
    r = doc["runs"][0]["results"][0]
    assert "\x00" not in r["message"]["text"]
    assert "\ud800" not in saida
    assert len(r["properties"]["evidence"]) <= 4000


def test_alvo_absoluto_nao_vaza_o_layout_da_maquina():
    """``properties.target`` sobe para o code scanning junto com o resto."""
    f = Finding("m.x", "/Users/alguem/projetos/segredo-do-cliente", "T", Severity.LOW)
    report = Report()
    report.add([f])
    doc = json.loads(report.to_sarif())
    alvo = doc["runs"][0]["results"][0]["properties"]["target"]
    assert alvo == "segredo-do-cliente"
    assert "/Users/alguem" not in json.dumps(doc)
    # Alvo de rede não tem esse problema e vai inteiro.
    f2 = Finding("m.x", "example.com:8443", "T", Severity.LOW)
    r2 = Report()
    r2.add([f2])
    doc2 = json.loads(r2.to_sarif())
    assert doc2["runs"][0]["results"][0]["properties"]["target"] == "example.com:8443"


def test_nome_de_arquivo_nao_utf8_nao_derruba_o_relatorio():
    """Um byte inválido no nome do arquivo não pode impedir TODO o relatório.

    `os.walk` devolve byte cru como surrogate solto (surrogateescape), e
    `quote` sobre o texto estourava UnicodeEncodeError — nenhum SARIF saía.
    macOS recusa criar esse nome, mas o CI e o Dockerfile são Linux, que é
    exatamente onde o SARIF é gerado de verdade. Encodar os BYTES é também o
    que a RFC 3986 manda.
    """
    assert _uri_de("cfg\udcff.env") == "cfg%FF.env"
    # E surrogate fora da faixa do surrogateescape (alcançável no Windows)
    # também não pode derrubar o relatório inteiro.
    assert _uri_de("cfg\ud800.env") is not None
    assert _uri_de("cfg\udc00.env") is not None


def test_espaco_nas_pontas_faz_parte_do_nome():
    """`strip` no caminho apontava o alerta para o arquivo errado.

    Com `config.env` (limpo) e `config.env ` (com o segredo) lado a lado, o
    alerta abria no primeiro: o revisor via linha benigna, concluía que a
    ferramenta errou, e o segredo seguia sem alerta.
    """
    assert _uri_de("config.env ") == "config.env%20"
    assert _uri_de("\tconfig.env") == "%09config.env"
