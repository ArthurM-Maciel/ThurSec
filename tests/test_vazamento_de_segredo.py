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
import hashlib
import string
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


def test_limitacao_conhecida_segredos_do_mesmo_tipo_colapsam(
    relatorio: Report,
) -> None:
    """**Documenta um defeito em aberto, não um comportamento desejado.**

    Duas credenciais do mesmo tipo no mesmo arquivo colapsam num achado só, e a
    segunda não aparece no relatório — falso negativo silencioso em classe
    CRITICAL. A identidade do achado vem do título (``module|target|title|
    severity``), e o título não distingue as duas.

    Três separadores foram tentados nesta rodada e os três falharam:

    * **número da linha** — quebra a identidade a cada edição do arquivo. Um
      comentário a mais no topo e o ``diff`` anuncia ``resolved`` para um
      segredo que continua lá, além de zerar a triagem do code scanning;
    * **hash do valor** — constante para ``Private Key (PEM)``, que é a única
      regra sem grupo de captura, então reabre o colapso justo na classe
      CRITICAL; colide em 24 bits com ~3.800 tentativas; e publicado no título
      vira oráculo que recupera segredo de baixa entropia;
    * **nenhum separador** (o estado atual) — o colapso acima.

    Escolher entre eles é decisão de contrato público: a identidade está no
    SQLite do ``--store``, no ``partialFingerprints`` do SARIF e na semântica
    do ``diff``. Está em aberto na #35.

    Quando for resolvido, este teste fica vermelho. É para ficar: troque-o
    pela asserção do comportamento novo.
    """
    chaves = [
        f
        for f in relatorio.sorted()
        if f.severity > Severity.INFO and "AWS Access Key ID" in f.title
    ]
    assert len(chaves) == 1, (
        "o colapso descrito acima mudou — se foi corrigido, reescreva este "
        "teste para afirmar o comportamento novo em vez de documentar o antigo."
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
    #
    # Os valores precisam ser DE FATO distintos. A primeira versão deste teste
    # usava `alfabeto[(i*7 + j*13) % 56]`, que tem período 8 em `i`: gerava 600
    # tokens e só 8 valores diferentes. Como `_redigir` recebe um conjunto, o
    # laço rodava 8 vezes e o teste passava igual no código quadrático — não
    # guardava nada.
    n = 3000
    # Alfabeto de 62 símbolos, não hex: em hex a entropia por caractere fica
    # abaixo do piso da regra genérica e metade dos valores não casaria.
    alfabeto = string.ascii_letters + string.digits
    valores = [
        "".join(
            alfabeto[b % len(alfabeto)]
            for b in hashlib.blake2s(str(i).encode(), digest_size=24).digest()
        )
        for i in range(n)
    ]
    assert len(set(valores)) == n, "o gerador precisa produzir valores distintos"
    (alvo / "bundle.js").write_text(
        ";".join(f'e{i}.token="{v}"' for i, v in enumerate(valores)) + "\n"
    )
    inicio = time.perf_counter()
    achados = _varre(alvo)
    decorrido = time.perf_counter() - inicio
    assert len(achados) >= n
    # Com a redação por achado, 3.000 valores distintos numa linha levavam a
    # ordem de minutos; por linha, levam centésimos.
    assert decorrido < 3.0, (
        f"{n} achados numa linha levaram {decorrido:.1f}s — custo voltou a "
        "escalar com achados por linha."
    )
    # E a evidência continua redigida, não só rápida.
    assert valores[5] not in achados[0].evidence
