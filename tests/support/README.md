# tests/support

- `credenciais.py`, `materializar.py` — credenciais sintéticas geradas em tempo
  de teste (nunca literais no repositório).
- `sarif-schema-2.1.0.json` — schema JSON oficial do SARIF 2.1.0 (draft-04),
  vendorizado para validar `Report.to_sarif()` sem rede.
  - Origem: https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json
  - Baixado uma vez em 2026-12-21; o teste nunca acessa a rede.
  - sha256: `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`
