"""Saída SARIF 2.1.0 — offline, contra achados reais do corpus.

Os achados vêm de rodar ``secret_scan`` no caso ``segredo-aws-env`` do corpus,
materializado como o harness do corpus faz (o arquivo guarda o token; o valor
nasce na execução). O schema oficial está em ``tests/fixtures/sarif`` (ver o
README de lá); a validação não faz rede.

Sem teste de ``locations`` ausente a partir de módulo: não existe no repositório
fixture gravada de artefato real de um módulo sem ``file`` (ver o relatório da
issue #34). Não se inventa uma.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from dataclasses import replace
from pathlib import Path

import jsonschema
import pytest

from tests.support.credenciais import GERADORES
from tests.test_corpus import SPECS, _materializar, _run_case
from thursec.core.finding import Finding, Severity
from thursec.core.i18n import get_lang, set_lang
from thursec.core.report import Report

FIXTURES = Path(__file__).parent / "fixtures" / "sarif"
CASO = "segredo-aws-env"


@pytest.fixture(autouse=True)
def _pt():
    previous = get_lang()
    set_lang("pt")
    try:
        yield
    finally:
        set_lang(previous)


@pytest.fixture(scope="module")
def achados() -> list[Finding]:
    name, case_dir, spec = next(s for s in SPECS if s[0] == CASO)
    with tempfile.TemporaryDirectory(prefix="thursec-sarif-") as tmp:
        root = _materializar(case_dir, spec, Path(tmp) / "alvo")
        reais = asyncio.run(_run_case(case_dir, spec, root))
    assert reais, "o caso do corpus deixou de produzir achados"
    # O alvo é um diretório temporário; fixá-lo mantém o fingerprint estável.
    return [replace(f, target="alvo") for f in reais]


def _report(achados: list[Finding]) -> Report:
    r = Report(engagement="teste")
    r.add(achados)
    return r


def _validar(doc: dict) -> None:
    schema = json.loads((FIXTURES / "sarif-schema-2.1.0.json").read_text())
    jsonschema.Draft4Validator(schema).validate(doc)


def test_valida_contra_o_schema_oficial(achados):
    doc = json.loads(_report(achados).to_sarif())
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    _validar(doc)


def test_bate_com_o_gabarito(achados):
    esperado = json.loads((FIXTURES / "esperado.sarif.json").read_text())
    assert json.loads(_report(achados).to_sarif()) == esperado


def test_sem_achados_e_sarif_valido_com_results_vazio():
    doc = json.loads(Report().to_sarif())
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []
    _validar(doc)


def test_saida_deterministica(achados):
    r = _report(achados)
    assert r.to_sarif() == r.to_sarif()
    outro = Report(engagement="outro", findings=list(reversed(achados)))
    assert outro.to_sarif().encode() == r.to_sarif().encode()


def test_segredo_em_claro_nao_aparece_na_saida(achados):
    saida = _report(achados).to_sarif()
    for token, especie in {
        "__CHAVE_AWS__": "aws_access_key_id",
        "__SEGREDO_AWS__": "aws_secret_access_key",
    }.items():
        assert GERADORES[especie](f"{CASO}-{token}") not in saida


def test_localizacao_relativa_com_linha(achados):
    doc = json.loads(_report(achados).to_sarif())
    for res in doc["runs"][0]["results"]:
        phys = res["locations"][0]["physicalLocation"]
        uri = phys["artifactLocation"]["uri"]
        assert uri == ".env"
        assert not uri.startswith(("/", "file:"))
        assert phys["region"]["startLine"] >= 1


@pytest.mark.parametrize(
    ("severidade", "nivel"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "note"),
    ],
)
def test_severidade_vira_level(achados, severidade, nivel):
    base = achados[0]
    f = replace(base, severity=severidade, metadata=dict(base.metadata))
    doc = json.loads(_report([f]).to_sarif())
    assert doc["runs"][0]["results"][0]["level"] == nivel


def test_regras_unicas_com_recomendacao(achados):
    doc = json.loads(_report(achados + achados[:1]).to_sarif())
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    ids = [r["id"] for r in rules]
    assert ids == sorted(set(ids))
    assert all(r["help"]["text"] for r in rules)


def test_cli_grava_sarif_e_recusa_extensao_desconhecida(achados, tmp_path):
    from thursec.cli import _write_report

    destino = tmp_path / "r.sarif"
    _write_report(_report(achados), destino)
    _validar(json.loads(destino.read_text()))

    with pytest.raises(SystemExit) as e:
        _write_report(_report(achados), tmp_path / "r.xyz")
    assert ".sarif" in str(e.value)
