# ThurSec — instruções do repositório

## Leia nesta ordem, antes de agir

1. **`docs/CHARTER.md`** — para quem é, o que conta como sucesso, e os
   não-objetivos. Em conflito entre uma issue e a carta, **a carta vence** e a
   issue é contestada, não executada.
2. **`docs/LOOP.md`** — como uma rodada funciona, quais são os portões e o que
   nunca é automático.
3. **`docs/DOGFOOD.md`** — o que o Arthur tentou fazer de verdade e não deu.

## Autonomia neste repositório

**Decidido em 14/12/2026.** Este repo é a exceção à regra global do Arthur de
"pede e espera" para repositórios fora do Portal do Parceiro.

Aqui os agentes **mesclam na `main` sozinhos**, desde que:

- os cinco portões estejam verdes, **todos efetivamente rodados**; e
- o agente Adversário não tenha deixado achado em aberto.

Qualquer outra combinação → abre PR, escreve o motivo em uma frase, e **para**.

O Arthur audita depois, pelo CHANGELOG. Por isso a entrada de CHANGELOG não é
burocracia: **é o canal de auditoria dele.** Ela descreve o problema do
operador, não a mudança de código.

## Os cinco portões

**Um comando só. Não rode os cinco à mão:**

```bash
PY=.venv/bin/python ./scripts/portoes.sh
```

É literalmente o que o CI executa. O script existe porque dar um portão como
verde sem ter rodado é o erro mais fácil deste projeto — já aconteceu, com o
self-scan rodado em uma das duas categorias e reportado como completo. Ou roda
tudo, ou falha.

Para referência, o que ele cobre: `ruff` → `mypy` → `pytest` → corpus
(precisão ≥ 0.90, revocação ≥ 0.80) → self-scan do ThurSec contra o próprio
repositório.

**Nunca afrouxe um portão.** Mexer em `[tool.ruff]`, nos pisos do corpus, em
`skip`/`xfail` ou no workflow do CI para fazer algo passar é a falha mais grave
possível aqui — isso para a rodada e vai para o Arthur. Um piso que não passa é
a mudança falhando.

## Ambiente

- O venv local é **3.14**; o piso declarado é **3.11**. A suíte local não cobre
  o piso — já passou um `SyntaxError` que só aparecia lá. O CI cobre os dois.
- Rode tudo pelo venv: `.venv/bin/python -m pytest`, etc. O `python` do sistema
  não tem as dependências.
- A CLI está instalada via `pipx install -e`, então edições refletem na hora.
  Não mande o Arthur ativar o venv para usar o `thursec`.

## Regras que não se negociam

- **Nada toca a rede, a AWS, o Supabase ou o Cognito de verdade.** Fixture
  gravada, sempre. A suíte inteira roda offline, sem segredo.
- **Nenhum alvo da Raiô, em nenhum módulo, sem o OK do Arthur para aquela
  execução.** Vale para módulo passivo também: uma consulta de DNS ou de
  Certificate Transparency já aparece em log. Módulo ativo contra infra da Raiô
  acende GuardDuty, WAF e SIEM, e **alerta de segurança acorda gente de
  plantão**. Um falso alarme disparado por agente autônomo queima exatamente a
  confiança que este projeto existe para construir.
  - Não escreva, não edite e não commite `scope.yaml` com host da Raiô.
  - Não sugira um comando apontado para a Raiô como "próximo passo" — ofereça,
    e espere ele responder.
  - O OK é por execução, não por sessão: um "pode ir" de ontem não vale hoje.
- **Nenhum módulo de detecção sem fixture de artefato real.**
- **O repo é público.** Nenhum domínio da Raiô, e-mail de trabalho ou IP interno
  em exemplo, fixture, doc ou teste. Use `example.com`.
- **Commits e PRs em português, só em nome do Arthur.** Nenhum trailer
  `Co-Authored-By: Claude`, em lugar nenhum.
- **`intensity` correta é segurança, não detalhe.** `PASSIVE` = nenhum pacote ao
  alvo. `ACTIVE`/`INTRUSIVE` = passa pelo scope gate.

## O volante

Falso positivo **primeiro** vira caso em `tests/corpus/` com `expect: []`, com o
CI ficando vermelho; **depois** o detector é corrigido. Nessa ordem a regressão
fica impossível; na inversa, você conserta e perde a prova.
