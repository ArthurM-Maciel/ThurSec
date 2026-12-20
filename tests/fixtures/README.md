# tests/fixtures

## sarif-schema-2.1.0.json

Schema JSON oficial do SARIF 2.1.0 (JSON Schema draft-04), usado por
`tests/test_sarif.py` para validar a saída de `Report.to_sarif()` offline.

- Origem: <https://github.com/oasis-tcs/sarif-spec>, arquivo
  `sarif-2.1/schema/sarif-schema-2.1.0.json` (branch `main`), baixado uma vez em
  2026-12-20. Não é editado à mão; para atualizar, baixe de novo.
- `id` interno: `https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json`
- SHA-256: `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`
- Licença: conteúdo do OASIS SARIF TC, regido pelas políticas do OASIS (IPR
  Policy, modo RF on RAND; ver `LICENSE.md` do repositório de origem). O
  repositório de origem não traz um SPDX id próprio; o arquivo é redistribuído
  aqui sem alteração, só para teste.

## sarif/segredo-aws-env.sarif.json

Saída real de `secret_scan` sobre `tests/corpus/cases/segredo-aws-env/`, com as
credenciais materializadas pelo harness do corpus. Só `tool.driver.version` e os fingerprints (que embutem o alvo, um diretório temporário) são
normalizado na comparação. Não contém o valor do segredo.
