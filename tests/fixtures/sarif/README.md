# Schema SARIF 2.1.0

`sarif-schema-2.1.0.json` é o JSON Schema oficial do SARIF 2.1.0 (OASIS,
errata 01), baixado sem alteração uma única vez, para a suíte validar a saída
`.sarif` offline (`tests/test_sarif.py`, draft-04).

- Origem: https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
- Baixado em: 2026-12-19
- SHA-256: `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`

`esperado.sarif.json` é o gabarito, escrito à mão, dos achados reais de
`secret_scan` sobre o caso `segredo-aws-env` do corpus (alvo fixado em
`alvo` para o fingerprint não depender do diretório temporário).
