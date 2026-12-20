"""Saída SARIF 2.1.0 — o formato que o Code Scanning do GitHub lê.

Offline: o schema oficial do OASIS está vendorado em ``tests/fixtures/`` e o
esperado do ``secret_scan`` vem de uma execução real sobre o artefato do corpus
``segredo-aws-env``, com as credenciais materializadas (nunca escritas).
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft4Validator

from tests.support.credenciais import GERADORES
from tests.test_corpus import _materializar, _run_case
from thursec.core.finding import Finding, Severity
from thursec.core.i18n import get_lang, set_lang
from thursec.core.report import SARIF_SEVERITY, Report

FIXTURES = Path(__file__).parent / "fixtures"
SCHEMA = json.loads((FIXTURES / "sarif-schema-2.1.0.json").read_text())
CASE = Path(__file__).parent / "corpus" / "cases" / "segredo-aws-env"
ESPERADO = FIXTURES / "sarif" / "segredo-aws-env.sarif.json"


@pytest.fixture(autouse=True)
def _pt():
    antes = get_lang()
    set_lang("pt")
    yield
    set_lang(antes)


def _validar(doc: dict[str, Any]) -> None:
    Draft4Validator(SCHEMA).validate(doc)


def _normalizar(doc: dict[str, Any]) -> dict[str, Any]:
    """Zera só o volátil: a versão da ferramenta muda a cada release e o
    fingerprint embute o alvo, que aqui é um diretório temporário."""
    doc = json.loads(json.dumps(doc))
    for run in doc["runs"]:
        run["tool"]["driver"]["version"] = "<versao>"
        for res in run["results"]:
            res["partialFingerprints"]["thursecFingerprint/v1"] = "<fingerprint>"
    return doc


def _achados_do_corpus() -> tuple[list[Finding], dict[str, str]]:
    spec = yaml.safe_load((CASE / "manifest.yaml").read_text())
    assert spec["modules"] == ["deps_secrets.secret_scan"]
    assert "origin" in spec and spec["origin"]
    with tempfile.TemporaryDirectory() as tmp:
        root = _materializar(CASE, spec, Path(tmp) / "alvo")
        findings = asyncio.run(_run_case(CASE, spec, root))
    segredos = {
        token: GERADORES[especie](f"{spec['name']}-{token}")
        for token, especie in spec["materialize"].items()
    }
    return findings, segredos


def _report(findings: list[Finding]) -> Report:
    r = Report(engagement="teste")
    r.add(findings)
    return r


# --- secret_scan real -------------------------------------------------------
def test_secret_scan_sarif_bate_com_o_esperado_e_valida_no_schema():
    findings, _ = _achados_do_corpus()
    doc = json.loads(_report(findings).to_sarif())
    _validar(doc)
    # O que se normaliza abaixo continua sendo verificado: o fingerprint do
    # SARIF tem de ser o do Finding correspondente.
    assert sorted(
        r["partialFingerprints"]["thursecFingerprint/v1"]
        for r in doc["runs"][0]["results"]
    ) == sorted(f.fingerprint for f in findings)
    esperado = json.loads(ESPERADO.read_text())
    assert _normalizar(doc) == esperado


def test_secret_scan_sarif_nao_vaza_o_segredo():
    findings, segredos = _achados_do_corpus()
    saida = _report(findings).to_sarif()
    assert segredos
    for valor in segredos.values():
        assert valor not in saida


def test_secret_scan_regra_e_localizacao():
    findings, _ = _achados_do_corpus()
    doc = json.loads(_report(findings).to_sarif())
    run = doc["runs"][0]
    ids_regras = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert ids_regras == {res["ruleId"] for res in run["results"]}
    for res in run["results"]:
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"] == {"uri": ".env", "uriBaseId": "%SRCROOT%"}
        assert loc["region"]["startLine"] >= 1


# --- severidade -------------------------------------------------------------
@pytest.mark.parametrize(
    ("sev", "level", "score"),
    [
        (Severity.CRITICAL, "error", "9.5"),
        (Severity.HIGH, "error", "8.0"),
        (Severity.MEDIUM, "warning", "5.5"),
        (Severity.LOW, "note", "3.0"),
        (Severity.INFO, "note", "0.0"),
    ],
)
def test_severidade_cinco_niveis(sev, level, score):
    f = Finding(module="x.mod", target="t", title="Algo", severity=sev)
    doc = json.loads(_report([f]).to_sarif())
    _validar(doc)
    res = doc["runs"][0]["results"][0]
    assert res["level"] == level
    assert res["properties"]["security-severity"] == score
    assert isinstance(res["properties"]["security-severity"], str)
    assert SARIF_SEVERITY[sev] == (level, score)


# --- sem file/line ----------------------------------------------------------
def test_achado_sem_file_line_nao_tem_locations():
    f = Finding(
        module="web.tls_headers",
        target="host.example.com",
        title="Cabeçalho HSTS ausente",
        severity=Severity.MEDIUM,
        recommendation="Envie Strict-Transport-Security com max-age >= 31536000.",
        evidence="(sem cabeçalho)",
    )
    doc = json.loads(_report([f]).to_sarif())
    _validar(doc)
    run = doc["runs"][0]
    res = run["results"][0]
    assert "locations" not in res
    assert res["ruleId"] == "web.tls_headers/cabe-alho-hsts-ausente"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == [res["ruleId"]]
    assert res["message"]["text"] == (
        "Cabeçalho HSTS ausente\n\n"
        "Envie Strict-Transport-Security com max-age >= 31536000."
    )
    assert res["partialFingerprints"]["thursecFingerprint/v1"] == f.fingerprint


def test_file_sem_line_nao_inventa_localizacao():
    f = Finding(
        module="m.x", target="t", title="T", severity=Severity.LOW,
        metadata={"file": "a.py"},
    )
    assert "locations" not in json.loads(_report([f]).to_sarif())["runs"][0]["results"][0]


def test_caminho_absoluto_ou_fora_da_raiz_nao_vira_localizacao():
    for caminho in ("/etc/passwd", "../x.py", "C:/x.py"):
        f = Finding(
            module="m.x", target="t", title="T", severity=Severity.LOW,
            metadata={"file": caminho, "line": 3},
        )
        res = json.loads(_report([f]).to_sarif())["runs"][0]["results"][0]
        assert "locations" not in res


def test_usa_o_conjunto_colapsado():
    a = Finding(module="a.m", target="t", title="Mesmo", severity=Severity.HIGH,
                metadata={"dedup_key": "k"})
    b = Finding(module="b.m", target="t", title="Mesmo", severity=Severity.HIGH,
                metadata={"dedup_key": "k"})
    doc = json.loads(_report([a, b]).to_sarif())
    assert len(doc["runs"][0]["results"]) == 1


def test_relatorio_vazio_valida():
    doc = json.loads(Report().to_sarif())
    _validar(doc)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"] == []


# --- CLI --------------------------------------------------------------------
def test_cli_grava_sarif_e_rejeita_extensao_desconhecida(tmp_path):
    from thursec.cli import _write_report

    r = _report([Finding(module="m.x", target="t", title="T", severity=Severity.LOW)])
    destino = tmp_path / "x.sarif"
    _write_report(r, destino)
    _validar(json.loads(destino.read_text()))
    with pytest.raises(SystemExit) as exc:
        _write_report(r, tmp_path / "x.xyz")
    assert ".sarif" in str(exc.value)
