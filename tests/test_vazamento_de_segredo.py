"""O relatório nunca grava um segredo em claro, e nunca engole um achado.

Dois defeitos levantados pelo papel Adversário no PR #52. Os dois sobreviviam
à suíte inteira e aos cinco portões, porque nenhum teste olhava o relatório
*exportado* — olhavam o módulo.

1. **Vazamento.** ``_redact_line`` mascara só o valor do próprio achado. Numa
   linha com duas credenciais, o achado da primeira publica a segunda em claro,
   e vice-versa. O README afirma que evidência sai redigida, e o SARIF sobe para
   o code scanning do GitHub — então a promessa quebrada vira dado publicado.

2. **Achado engolido.** A identidade do achado não inclui a linha, e o título
   não a trazia, então duas credenciais do mesmo tipo no mesmo arquivo
   colapsavam numa só em ``Report.add``. A segunda credencial vazada sumia do
   relatório sem deixar rastro — um falso negativo em classe CRITICAL.
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from tests.support.credenciais import chave_aws, segredo_aws
from thursec.core.engine import Engine, Registry
from thursec.core.finding import Severity
from thursec.core.report import Report

_REGISTRY = Registry().discover()

CHAVE_A = chave_aws("vazamento-a")
CHAVE_B = chave_aws("vazamento-b")
SEGREDO = segredo_aws("vazamento-c")


@pytest.fixture(scope="module")
def relatorio() -> Report:
    """Varre um .env com duas credenciais numa linha e uma terceira abaixo."""
    with tempfile.TemporaryDirectory(prefix="thursec-vazamento-") as tmp:
        raiz = Path(tmp)
        (raiz / ".env").write_text(
            "NODE_ENV=production\n"
            f"export AWS_ACCESS_KEY_ID={CHAVE_A} AWS_SECRET_ACCESS_KEY={SEGREDO}\n"
            "DATABASE_URL=postgres://app:app@localhost:5432/app\n"
            f"BACKUP_AWS_ACCESS_KEY_ID={CHAVE_B}\n"
        )
        modulo = _REGISTRY.get("deps_secrets.secret_scan")
        assert modulo is not None
        resultado = asyncio.run(Engine(_REGISTRY).run_module(modulo, str(raiz)))
        assert resultado.ok, resultado.error

        relatorio = Report(engagement="teste-de-vazamento")
        relatorio.add(resultado.findings)
        return relatorio


@pytest.mark.parametrize("formato", ["to_json", "to_sarif", "to_markdown", "to_html"])
@pytest.mark.parametrize(
    "credencial", [("chave A", CHAVE_A), ("chave B", CHAVE_B), ("segredo", SEGREDO)]
)
def test_nenhum_segredo_sai_em_claro(
    relatorio: Report, formato: str, credencial: tuple[str, str]
) -> None:
    nome, valor = credencial
    saida = getattr(relatorio, formato)()
    assert valor not in saida, (
        f"{formato}: a {nome} saiu EM CLARO no relatório. Evidência redigida é "
        "promessa escrita no README, e o SARIF sobe para o code scanning do "
        "GitHub — um vazamento aqui é publicação, não só log local."
    )


def test_duas_chaves_do_mesmo_tipo_no_mesmo_arquivo_sao_dois_achados(
    relatorio: Report,
) -> None:
    chaves = [
        f
        for f in relatorio.sorted()
        if f.severity > Severity.INFO and "AWS Access Key ID" in f.title
    ]
    assert len(chaves) == 2, (
        f"esperava 2 achados de AWS Access Key ID, veio {len(chaves)}. "
        "Duas credenciais do mesmo tipo no mesmo arquivo colapsaram numa só: "
        "a segunda credencial vazada sumiu do relatório."
    )
    # E precisam ser distinguíveis por quem lê, não só contáveis.
    assert len({f.title for f in chaves}) == 2, (
        "os dois achados têm o mesmo título, então quem lê o relatório não "
        "consegue dizer a qual linha cada um se refere."
    )
