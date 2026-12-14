"""Credenciais sintéticas, geradas — nunca escritas no repositório.

O push de uma fixture com um segredo da AWS escrito por extenso foi recusado
pelo Secret Scanning do GitHub, e a recusa estava certa: um literal com forma de
credencial num repositório público vai tropeçar em todo scanner que existe, e
"liberar a exceção" treina exatamente o reflexo que este projeto combate.

A saída não é enfraquecer a fixture, é não guardá-la. Os valores aqui têm
formato válido, são determinísticos (mesma semente, mesmo valor, então o teste
não fica instável) e não existem em lugar nenhum do histórico do git.

Nenhum deles autentica em conta alguma.
"""

from __future__ import annotations

import random
import string

_BASE64ISH = string.ascii_letters + string.digits + "/+"
_MAIUSC_NUM = string.ascii_uppercase + string.digits


def chave_aws(semente: str = "thursec") -> str:
    """AKIA + 16 caracteres — o formato de um AWS Access Key ID."""
    rng = random.Random(f"{semente}-access-key-id")
    return "AKIA" + "".join(rng.choice(_MAIUSC_NUM) for _ in range(16))


def segredo_aws(semente: str = "thursec") -> str:
    """40 caracteres — o formato de um AWS Secret Access Key.

    A geração se repete até o valor não terminar em ``EXAMPLE``, que o
    ``secret_scan`` ignora de propósito por ser a convenção de credencial
    documentada da AWS. Sem isso, uma semente azarada faria o teste medir a
    exceção em vez do vazamento.
    """
    for tentativa in range(100):
        rng = random.Random(f"{semente}-secret-access-key-{tentativa}")
        valor = "".join(rng.choice(_BASE64ISH) for _ in range(40))
        if not valor.upper().endswith("EXAMPLE"):
            return valor
    raise RuntimeError("não foi possível gerar um segredo sintético utilizável")


# Mapa usado pelo corpus: o manifesto declara o token, não o valor.
GERADORES = {
    "aws_access_key_id": chave_aws,
    "aws_secret_access_key": segredo_aws,
}
