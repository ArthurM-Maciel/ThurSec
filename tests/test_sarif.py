"""`Report.to_sarif()` e `-o x.sarif`: formato, mapeamento, vazamento, schema."""

from __future__ import annotations

import asyncio
import json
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
        ("./src\\app.py", "src/app.py"),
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
