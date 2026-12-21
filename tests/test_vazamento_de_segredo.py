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
import time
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


# --- achados do Adversário sobre a PRÓPRIA correção (rodada de 21/12) -------
def _varre(raiz: Path) -> list:
    modulo = _REGISTRY.get("deps_secrets.secret_scan")
    assert modulo is not None
    resultado = asyncio.run(Engine(_REGISTRY).run_module(modulo, str(raiz)))
    assert resultado.ok, resultado.error
    return [f for f in resultado.findings if f.severity > Severity.INFO]


def test_deslocar_a_linha_nao_inventa_achado_novo(tmp_path: Path) -> None:
    """A identidade do achado tem de sobreviver a uma linha a mais no topo.

    ``Finding.fingerprint`` promete que o mesmo problema dá o mesmo id, e é com
    isso que o ``diff`` decide o que foi resolvido. A primeira tentativa de
    separar dois achados pôs o número da linha no título — e aí acrescentar um
    comentário no topo do arquivo renomeava todo achado dele: o ``diff``
    anunciava ``resolved`` para um segredo que continuava lá. Falso positivo
    que *tranquiliza* é o pior tipo, e no SARIF ele ainda zera a triagem do
    code scanning, que casa alerta por ``partialFingerprints``.
    """
    alvo = tmp_path / "repo"
    alvo.mkdir()
    (alvo / ".env").write_text(f"AWS_ACCESS_KEY_ID={CHAVE_A}\n")
    antes = _varre(alvo)
    (alvo / ".env").write_text(f"# comentário novo no topo\nAWS_ACCESS_KEY_ID={CHAVE_A}\n")
    depois = _varre(alvo)

    assert len(antes) == len(depois) == 1
    assert antes[0].fingerprint == depois[0].fingerprint, (
        "o segredo não se moveu, só desceu uma linha — mas o relatório o "
        "tratou como achado novo, e o anterior como resolvido."
    )


def test_duas_credenciais_na_mesma_linha_sao_dois_achados(tmp_path: Path) -> None:
    """O caso que o corpus não cobria: mesma linha, não só mesmo arquivo.

    O caso de corpus põe as duas chaves em linhas diferentes, então provava o
    arquivo e não a linha. Com o número da linha como separador, duas chaves
    numa linha só voltavam a colapsar — o mesmo falso negativo, deslocado.
    """
    alvo = tmp_path / "repo"
    alvo.mkdir()
    (alvo / ".env").write_text(
        f"export AWS_KEY_PROD={CHAVE_A} AWS_KEY_DR={CHAVE_B}\n"
    )
    achados = _varre(alvo)
    relatorio = Report(engagement="mesma-linha")
    relatorio.add(achados)
    vivos = [f for f in relatorio.sorted() if f.severity > Severity.INFO]
    assert len(vivos) == 2, (
        f"duas credenciais distintas na mesma linha viraram {len(vivos)} "
        "achado(s) no relatório: uma delas sumiu."
    )
    assert len({f.fingerprint for f in vivos}) == 2


def test_corpo_de_chave_privada_nao_sai_na_evidencia(tmp_path: Path) -> None:
    """A regra de PEM casa só o cabeçalho; a chave é o que vem depois.

    Num ``.env`` de uma linha só — a forma comum de guardar PEM em variável de
    ambiente — o corpo da chave saía inteiro na evidência, e com ele dava para
    reconstruir o escalar privado. O achado é CRITICAL e o título diz "Private
    Key (PEM)": o módulo sabia que era uma chave privada e publicava os bytes.
    """
    corpo = (
        "MHcCAQEEIN7bQKd4yJ2mS1vXp9ZtLcR0eWfGhKjNbVxAoGCCqGSM49AwEHoUQDQgAE"
        "C1Xdm3N5qd1L5cepyCY5jkr8rL0Uvd5bxzHsDH1Iz477PfhilzkE6un0VWrUBzMXco"
    )
    alvo = tmp_path / "repo"
    alvo.mkdir()
    (alvo / ".env").write_text(
        'PRIVATE_KEY="-----BEGIN EC PRIVATE KEY-----\\n'
        f'{corpo}\\n-----END EC PRIVATE KEY-----\\n"\n'
    )
    achados = _varre(alvo)
    relatorio = Report(engagement="pem")
    relatorio.add(achados)
    for formato in ("to_json", "to_sarif", "to_markdown", "to_html"):
        saida = getattr(relatorio, formato)()
        assert corpo[:32] not in saida, (
            f"{formato}: o corpo da chave privada saiu no relatório."
        )


def test_redacao_nao_fica_quadratica_em_achados_da_mesma_linha(tmp_path: Path) -> None:
    """Uma linha minificada não pode travar a varredura.

    A redação recalculava a linha inteira uma vez por achado, então K achados
    numa linha custavam O(K²) — e o laço roda dentro do módulo que o portão de
    self-scan executa. Um arquivo de 33 KB levava 14 s; o teto de 1 MB levava
    a ordem de dias. A evidência é a mesma para todos os achados da linha, e
    por isso se calcula uma vez só.
    """
    alvo = tmp_path / "repo"
    alvo.mkdir()
    # Forma de bundle minificado de uma linha só, que é como isto aparece de
    # verdade: `_SKIP_DIRS` cobre dist/ e node_modules/, mas não static/ nem
    # public/ nem a raiz.
    n = 600
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
    valores = [
        "".join(alfabeto[(i * 7 + j * 13) % len(alfabeto)] for j in range(24))
        for i in range(n)
    ]
    (alvo / "bundle.js").write_text(
        ";".join(f'e{i}.token="{v}"' for i, v in enumerate(valores)) + "\n"
    )
    inicio = time.perf_counter()
    achados = _varre(alvo)
    decorrido = time.perf_counter() - inicio
    assert len(achados) >= n
    assert decorrido < 5.0, (
        f"{n} achados numa linha levaram {decorrido:.1f}s — custo não-linear "
        "em achados por linha."
    )
    # E a evidência continua redigida, não só rápida.
    assert valores[5] not in achados[0].evidence
