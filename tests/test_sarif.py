"""`Report.to_sarif()` e `-o x.sarif`: saída para o code scanning do GitHub.

O artefato vem do caso ``segredo-aws-env`` do corpus (ver o ``origin`` do
manifesto), materializado em tempo de teste: o valor do segredo nunca é escrito
no repositório, nem no golden.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft4Validator

from tests.support.credenciais import GERADORES
from tests.test_corpus import CASES_DIR, _materializar
from thursec import __version__, cli
from thursec.core.context import RunContext
from thursec.core.finding import Finding, Severity
from thursec.core.i18n import get_lang, set_lang
from thursec.core.report import Report
from thursec.modules.deps_secrets.secret_scan import SecretScan

SUPPORT = Path(__file__).parent / "support"
SCHEMA = json.loads((SUPPORT / "sarif-schema-2.1.0.json").read_text())
GOLDEN = SUPPORT / "golden" / "segredo-aws-env.sarif"
CASO = "segredo-aws-env"


@pytest.fixture(autouse=True)
def _force_english():
    prev = get_lang()
    set_lang("en")
    try:
        yield
    finally:
        set_lang(prev)


def _validar(doc: dict[str, Any]) -> None:
    Draft4Validator.check_schema(SCHEMA)
    erros = sorted(Draft4Validator(SCHEMA).iter_errors(doc), key=lambda e: list(e.path))
    assert not erros, "\n".join(f"{list(e.path)}: {e.message}" for e in erros)


def _segredos(case_name: str = CASO) -> list[str]:
    spec = yaml.safe_load((CASES_DIR / case_name / "manifest.yaml").read_text())
    return [
        GERADORES[str(especie)](f"{spec['name']}-{token}")
        for token, especie in spec["materialize"].items()
    ]


@pytest.fixture
def achados_reais(tmp_path, monkeypatch) -> list[Finding]:
    """O secret_scan de verdade sobre o artefato do corpus, com alvo relativo.

    O alvo entra no fingerprint; relativo, ele não depende do tmp_path e o
    golden fica estável.
    """
    spec = yaml.safe_load((CASES_DIR / CASO / "manifest.yaml").read_text())
    _materializar(CASES_DIR / CASO, spec, tmp_path / "artifacts")
    monkeypatch.chdir(tmp_path)
    return asyncio.run(SecretScan().run(RunContext(target="artifacts")))


def _sem_arquivo() -> Finding:
    """Achado de módulo sem arquivo/linha — só para o ramo sem physicalLocation."""
    return Finding(
        module="tls_headers.tls_check",
        target="host.example.com:443",
        title="Certificado expira em 10 dias host.example.com:443",
        severity=Severity.MEDIUM,
        description="O certificado expira em breve.",
        recommendation="Renove o certificado.",
        metadata={"also_seen_by": ["config_audit.x"]},
    )


def _relatorio(*findings: Finding) -> Report:
    r = Report()
    r.add(list(findings))
    return r


# --- schema ---------------------------------------------------------------
def test_relatorio_vazio_valida_e_tem_driver():
    doc = json.loads(Report().to_sarif())
    _validar(doc)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["name"] == "ThurSec"


def test_achados_reais_validam(achados_reais):
    doc = json.loads(_relatorio(*achados_reais, _sem_arquivo()).to_sarif())
    _validar(doc)


# --- severidade -----------------------------------------------------------
@pytest.mark.parametrize(
    "sev,level,score",
    [
        (Severity.CRITICAL, "error", 9.5),
        (Severity.HIGH, "error", 8.0),
        (Severity.MEDIUM, "warning", 5.5),
        (Severity.LOW, "note", 3.0),
        (Severity.INFO, "note", 0.0),
    ],
)
def test_severidade(sev, level, score):
    f = Finding(module="m.x", target="t.example.com", title="Algo", severity=sev)
    doc = json.loads(_relatorio(f).to_sarif())
    _validar(doc)
    res = doc["runs"][0]["results"][0]
    assert res["level"] == level
    assert res["properties"]["security-severity"] == score


# --- regras e resultados --------------------------------------------------
def test_regras_sem_duplicata_e_ruleindex_consistente(achados_reais):
    extra = [
        Finding(module="m.x", target=f"h{i}.example.com", title="Mesmo problema",
                severity=Severity.LOW, recommendation="Faça X.")
        for i in range(3)
    ]
    doc = json.loads(_relatorio(*achados_reais, *extra).to_sarif())
    run = doc["runs"][0]
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert len(ids) == len(set(ids))
    assert len(run["results"]) == len(achados_reais) + 3
    for res in run["results"]:
        assert ids[res["ruleIndex"]] == res["ruleId"]


def test_ruleid_do_secret_scan_e_o_nome_da_regra(achados_reais):
    doc = json.loads(_relatorio(*achados_reais).to_sarif())
    ids = {r["ruleId"] for r in doc["runs"][0]["results"]}
    assert {"AWS Access Key ID", "AWS Secret Access Key"} <= ids


def test_ruleid_de_outros_modulos_nao_tem_alvo_nem_caminho():
    f = _sem_arquivo()
    doc = json.loads(_relatorio(f).to_sarif())
    rid = doc["runs"][0]["results"][0]["ruleId"]
    assert rid == "tls_headers.tls_check/certificado-expira-em-10-dias"
    assert "example.com" not in rid and "/" not in rid.split("/", 1)[1]


def test_campos_do_resultado(achados_reais):
    doc = json.loads(_relatorio(*achados_reais).to_sarif())
    run = doc["runs"][0]
    for res, f in zip(run["results"], _relatorio(*achados_reais).sorted(), strict=True):
        assert res["partialFingerprints"] == {"thursec/v1": f.fingerprint}
        assert f.title in res["message"]["text"]
        assert f.description in res["message"]["text"]
        regra = run["tool"]["driver"]["rules"][res["ruleIndex"]]
        assert regra["help"]["text"] == f.recommendation


def test_also_seen_by_em_properties():
    doc = json.loads(_relatorio(_sem_arquivo()).to_sarif())
    assert doc["runs"][0]["results"][0]["properties"]["also_seen_by"] == ["config_audit.x"]


def test_ordem_vem_de_sorted(achados_reais):
    r = _relatorio(*achados_reais, _sem_arquivo())
    doc = json.loads(r.to_sarif())
    got = [x["partialFingerprints"]["thursec/v1"] for x in doc["runs"][0]["results"]]
    assert got == [f.fingerprint for f in r.sorted()]


# --- localização ----------------------------------------------------------
def test_com_arquivo_e_linha_tem_physical_location(achados_reais):
    doc = json.loads(_relatorio(*achados_reais).to_sarif())
    por_regra = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    loc = por_regra["AWS Access Key ID"]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == ".env"
    assert loc["region"]["startLine"] == 3


def test_sem_arquivo_nao_inventa_physical_location():
    doc = json.loads(_relatorio(_sem_arquivo()).to_sarif())
    res = doc["runs"][0]["results"][0]
    assert "physicalLocation" not in json.dumps(res)
    assert res["locations"][0]["logicalLocations"][0]["name"] == "host.example.com:443"


@pytest.mark.parametrize(
    "file",
    ["/etc/passwd", "../fora/x.py", "a/../../x.py", "file:///x/y", "C:\\x\\y.py", ""],
)
def test_caminho_inseguro_nunca_vira_uri(file):
    f = Finding(module="m.x", target="t.example.com", title="T",
                severity=Severity.HIGH, metadata={"file": file, "line": 3})
    doc = json.loads(_relatorio(f).to_sarif())
    _validar(doc)
    assert "physicalLocation" not in json.dumps(doc)


def test_barras_normalizadas():
    f = Finding(module="m.x", target="t.example.com", title="T",
                severity=Severity.HIGH, metadata={"file": "src\\app\\x.py", "line": 7})
    doc = json.loads(_relatorio(f).to_sarif())
    uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/app/x.py"


# --- segredo e determinismo -----------------------------------------------
def test_valor_do_segredo_nunca_aparece(achados_reais):
    saida = _relatorio(*achados_reais).to_sarif()
    segredos = _segredos()
    assert all(len(s) >= 20 for s in segredos)
    for s in segredos:
        assert s not in saida
    # e o mascaramento do módulo está lá, não um vazio
    assert "AKIA" in saida and "*" in saida


def test_deterministico(achados_reais):
    assert _relatorio(*achados_reais).to_sarif() == _relatorio(*achados_reais).to_sarif()


def test_golden(achados_reais):
    atual = json.loads(_relatorio(*achados_reais).to_sarif())
    golden = json.loads(GOLDEN.read_text())
    # a versão do produto muda a cada release; o resto do golden não.
    golden["runs"][0]["tool"]["driver"]["version"] = __version__
    assert atual == golden
    for s in _segredos():
        assert s not in GOLDEN.read_text()


# --- CLI ------------------------------------------------------------------
def _rodar_cli(tmp_path, monkeypatch, nome: str) -> Path:
    spec = yaml.safe_load((CASES_DIR / CASO / "manifest.yaml").read_text())
    alvo = _materializar(CASES_DIR / CASO, spec, tmp_path / "artifacts")
    out = tmp_path / nome
    monkeypatch.chdir(tmp_path)
    rc = cli.main(["run", str(alvo), "-c", "deps_secrets", "-o", str(out)])
    assert rc == 0
    return out


@pytest.mark.parametrize("nome", ["out.sarif", "out.SARIF"])
def test_cli_grava_sarif(tmp_path, monkeypatch, nome):
    out = _rodar_cli(tmp_path, monkeypatch, nome)
    doc = json.loads(out.read_text())
    _validar(doc)
    assert doc["runs"][0]["results"]
    for s in _segredos():
        assert s not in out.read_text()


def test_cli_extensao_invalida_continua_saindo(tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli._write_report(Report(), tmp_path / "out.xyz")
    assert ".sarif" in str(exc.value)
