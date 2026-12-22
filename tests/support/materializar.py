"""Materialização de casos do corpus, compartilhada com os testes de exportação."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from tests.support.credenciais import GERADORES


def materializar(case_dir: Path, spec: dict[str, Any], destino: Path) -> Path:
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
