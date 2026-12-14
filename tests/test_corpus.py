"""Corpus dourado — a função de aptidão do ThurSec.

O resto da suíte prova que o código *roda*. Isto prova que o achado está
*certo*, que é outra coisa e é a que decide se um operador confia na ferramenta.

Cada caso em ``tests/corpus/cases/`` é um artefato com gabarito: o que o ThurSec
deve encontrar ali, e — tão importante quanto — o que ele não pode inventar.

Duas medidas, e as duas reprovam o CI:

* **Precisão** — dos achados acima de INFO, quantos o gabarito confirma.
  Mede ruído. Pela carta, ruído é pior que ausência: um falso positivo ensina
  o operador a ignorar a ferramenta.
* **Revocação** — dos achados plantados, quantos foram encontrados.
  Mede cegueira.

Achados INFO ficam fora da conta: são contexto, não afirmação de defeito.

Qualquer achado acima de INFO que o gabarito não prevê conta como ruído. Não há
lista de perdão — se um caso emite algo legítimo a mais, isso entra no gabarito
explicitamente, por escrito.

**Os limiares só sobem.** Baixar um para fazer o CI passar não é correção, é a
mudança falhando — e `docs/LOOP.md` manda parar a rodada e chamar o Arthur.
"""

from __future__ import annotations

import asyncio
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.support.credenciais import GERADORES
from thursec.core.engine import Engine, Registry
from thursec.core.finding import Finding, Severity

CASES_DIR = Path(__file__).parent / "corpus" / "cases"

MIN_PRECISION = 0.90
MIN_RECALL = 0.80

_REGISTRY = Registry().discover()


# --- carga ----------------------------------------------------------------
def _load_specs() -> list[tuple[str, Path, dict[str, Any]]]:
    specs = []
    for manifest in sorted(CASES_DIR.glob("*/manifest.yaml")):
        data = yaml.safe_load(manifest.read_text()) or {}
        specs.append((data.get("name") or manifest.parent.name, manifest.parent, data))
    return specs


SPECS = _load_specs()


# --- execução -------------------------------------------------------------
@dataclass(slots=True)
class Outcome:
    name: str
    claims: list[Finding] = field(default_factory=list)
    matched: list[Finding] = field(default_factory=list)
    noise: list[Finding] = field(default_factory=list)
    missed: list[dict[str, Any]] = field(default_factory=list)


def _materializar(case_dir: Path, spec: dict[str, Any], destino: Path) -> Path:
    """Copia os artefatos do caso e troca os tokens por credenciais geradas.

    Um literal com forma de credencial não entra no repositório: o Secret
    Scanning do GitHub recusa o push, e liberar a exceção treina exatamente o
    reflexo que este projeto combate. O arquivo guarda ``__CHAVE_AWS__``; o
    valor nasce aqui, na execução, e morre com o diretório temporário.

    A cópia também protege o repositório de um módulo que escreva no alvo.
    """
    origem = case_dir / (spec.get("target") or "artifacts")
    assert origem.exists(), f"caso {spec.get('name')}: alvo {origem} não existe"
    shutil.copytree(origem, destino, dirs_exist_ok=True)

    tokens = spec.get("materialize") or {}
    valores: dict[str, str] = {}
    for token, especie in tokens.items():
        gerador = GERADORES.get(str(especie))
        assert gerador is not None, (
            f"caso {spec.get('name')}: materialize desconhecido {especie!r}. "
            f"Espécies disponíveis: {sorted(GERADORES)}"
        )
        valores[str(token)] = gerador(f"{spec.get('name')}-{token}")

    if valores:
        for arquivo in destino.rglob("*"):
            if not arquivo.is_file():
                continue
            try:
                texto = arquivo.read_text()
            except (UnicodeDecodeError, OSError):
                continue  # binário ou ilegível: não é alvo de substituição
            trocado = texto
            for token, valor in valores.items():
                trocado = trocado.replace(token, valor)
            if trocado != texto:
                arquivo.write_text(trocado)
    return destino


async def _run_case(case_dir: Path, spec: dict[str, Any], root: Path) -> list[Finding]:

    scope = None
    if spec.get("scope"):
        from thursec.core.scope import Scope

        scope = Scope.from_file(case_dir / spec["scope"])

    engine = Engine(_REGISTRY, scope=scope, options=dict(spec.get("options") or {}))
    findings: list[Finding] = []
    for module_id in spec.get("modules") or []:
        module = _REGISTRY.get(module_id)
        assert module is not None, (
            f"caso {spec.get('name')}: módulo {module_id!r} não existe. "
            "O gabarito aponta para um módulo que saiu do projeto."
        )
        result = await engine.run_module(module, str(root))
        assert not result.skipped, (
            f"caso {spec.get('name')}: {module_id} foi PULADO — {result.skip_reason}. "
            "Um caso do corpus precisa rodar de verdade; declare um 'scope:' no "
            "manifesto se o módulo exige escopo."
        )
        assert result.ok, f"caso {spec.get('name')}: {module_id} falhou — {result.error}"
        findings.extend(result.findings)
    return findings


def _matches(expectation: dict[str, Any], f: Finding) -> bool:
    wanted_module = expectation.get("module")
    if wanted_module and f.module != wanted_module:
        return False
    pattern = expectation.get("title_matches")
    if pattern and not re.search(str(pattern), f.title, re.IGNORECASE):
        return False
    floor = expectation.get("severity_at_least")
    return not (floor and f.severity < Severity.parse(floor))


def _score(spec: dict[str, Any], findings: list[Finding]) -> Outcome:
    outcome = Outcome(name=spec.get("name") or "?")
    # INFO é contexto, não afirmação de defeito — fica fora das duas medidas.
    outcome.claims = [f for f in findings if f.severity > Severity.INFO]

    taken: set[int] = set()
    for expectation in spec.get("expect") or []:
        hit = next(
            (f for f in outcome.claims if id(f) not in taken and _matches(expectation, f)),
            None,
        )
        if hit is None:
            outcome.missed.append(expectation)
        else:
            taken.add(id(hit))
            outcome.matched.append(hit)

    outcome.noise = [f for f in outcome.claims if id(f) not in taken]
    return outcome


@pytest.fixture(scope="module")
def outcomes() -> dict[str, Outcome]:
    assert SPECS, (
        "O corpus está vazio. Ele é a função de aptidão do projeto: sem caso, "
        "'qualidade' volta a ser opinião. Veja tests/corpus/README.md."
    )

    async def run_all() -> dict[str, Outcome]:
        results = {}
        for name, case_dir, spec in SPECS:
            with tempfile.TemporaryDirectory(prefix="thursec-corpus-") as tmp:
                root = _materializar(case_dir, spec, Path(tmp) / "alvo")
                results[name] = _score(spec, await _run_case(case_dir, spec, root))
        return results

    return asyncio.run(run_all())


# --- os portões -----------------------------------------------------------
@pytest.mark.parametrize("case_name", [name for name, _, _ in SPECS])
def test_caso_do_corpus(outcomes: dict[str, Outcome], case_name: str) -> None:
    """Cada caso responde por si, para o erro apontar o artefato certo."""
    o = outcomes[case_name]

    if o.noise:
        linhas = "\n".join(f"    - [{f.severity.name}] {f.title}" for f in o.noise)
        pytest.fail(
            f"'{case_name}': {len(o.noise)} achado(s) que o gabarito não prevê "
            f"— isto é ruído:\n{linhas}\n"
            "  Ou o detector tem um falso positivo, ou o gabarito está "
            "desatualizado. Decida qual, não silencie."
        )

    if o.missed:
        linhas = "\n".join(f"    - {m}" for m in o.missed)
        pytest.fail(
            f"'{case_name}': {len(o.missed)} achado(s) plantado(s) que passaram "
            f"batidos:\n{linhas}"
        )


def test_precisao_do_corpus(outcomes: dict[str, Outcome]) -> None:
    claims = sum(len(o.claims) for o in outcomes.values())
    matched = sum(len(o.matched) for o in outcomes.values())
    # Sem nenhuma afirmação, não há afirmação errada.
    precisao = 1.0 if claims == 0 else matched / claims
    assert precisao >= MIN_PRECISION, (
        f"Precisão {precisao:.2f} abaixo do piso {MIN_PRECISION:.2f} "
        f"({matched}/{claims} achados confirmados pelo gabarito). "
        "O piso não desce: veja docs/LOOP.md, 'Nunca automático'."
    )


def test_revocacao_do_corpus(outcomes: dict[str, Outcome]) -> None:
    esperados = sum(len(o.matched) + len(o.missed) for o in outcomes.values())
    encontrados = sum(len(o.matched) for o in outcomes.values())
    revocacao = 1.0 if esperados == 0 else encontrados / esperados
    assert revocacao >= MIN_RECALL, (
        f"Revocação {revocacao:.2f} abaixo do piso {MIN_RECALL:.2f} "
        f"({encontrados}/{esperados} achados plantados foram encontrados). "
        "O piso não desce: veja docs/LOOP.md, 'Nunca automático'."
    )
