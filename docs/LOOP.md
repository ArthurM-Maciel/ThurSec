# O loop de construção

Uma **rodada** = uma issue, do começo ao fim, por cinco papéis em sequência.
Nunca duas issues na mesma rodada.

## Loop interno — por issue

| # | Papel | Recebe | Entrega |
| --- | --- | --- | --- |
| 1 | **Escopo** | A issue + a carta | Spec com critério de aceite e **qual fixture prova**. Contesta a issue se ela briga com a carta. |
| 2 | **Construtor** | A spec | Código + testes + fixture, offline. Não inventa escopo além da spec. |
| 3 | **Adversário** | O diff, sem a spec | Tentativa de derrubar: falso positivo, bypass do scope gate, entrada que quebra. |
| 4 | **Revisor** | Diff + carta + CLAUDE.md | Parecer: deriva de escopo, qualidade, regras do projeto. |
| 5 | **Integrador** | Tudo acima | Merge ou PR, CHANGELOG, fecha a issue, atualiza o corpus. |

O **Adversário recebe o diff sem a spec de propósito.** Se ele ler o critério de
aceite, vai confirmá-lo. O trabalho dele é tentar provar que o achado é mentira,
não conferir se o autor cumpriu o combinado.

## Os portões

Todos precisam passar, em ordem. Nenhum é opcional.

```bash
./scripts/portoes.sh      # ruff → mypy → pytest → corpus → self-scan
```

**Rode o script, nunca os comandos soltos.** Ele existe porque dar um portão
como verde sem ter rodado é o erro mais fácil daqui, e já aconteceu.

O **self-scan** é o ThurSec auditando o próprio repositório. Ferramenta de
segurança que não se audita não tem autoridade para auditar as outras.

## Regra de integração

- **Todos os portões verdes e o Adversário sem achado aberto** → o Integrador
  mescla na `main` sozinho. O Arthur audita depois, pelo CHANGELOG.
- **Qualquer portão vermelho, ou achado do Adversário em aberto** → abre PR,
  escreve o porquê, **para**. Não tenta de novo na mesma rodada.

## Nunca automático

Estas cinco coisas param a rodada e esperam o Arthur, sempre:

1. **Baixar ou remover um portão.** Um limiar que não passa é a issue falhando,
   nunca o limiar estando errado. Mexer em `ruff.toml`, no limiar do corpus ou
   em `@pytest.mark.skip` para passar no CI é a falha mais grave possível aqui.
2. **Chamar AWS, Supabase de produção, Cognito ou SES de verdade.** Fixture
   gravada, sempre. A validação ao vivo é do Arthur.
3. **Emendar a carta.** Só o Curador propõe; só o Arthur decide.
4. **Publicar release ou mexer em versão.**
5. **Qualquer segredo**, em qualquer forma.

## Loop externo — semanal, um agente só

O **Curador** roda uma vez por semana, não escreve código, e lê:

- `docs/DOGFOOD.md` — o que o Arthur tentou e não serviu
- os números do corpus ao longo da semana
- os PRs e merges da semana

E entrega: **o backlog reordenado**, issues novas a partir do diário de uso, e no
máximo uma proposta de emenda à carta.

É aqui que mora o auto-melhoramento real. O loop interno melhora o código; o loop
externo melhora **a fila** — que é o que de fato decide se isso vira produto ou
vira mais código que ninguém usa.

## Papéis fora da rodada

Dois papéis não entram na sequência de cinco, porque o trabalho deles não cabe
em "uma issue, um diff":

- **`thursec-laboratorio`** — fabrica alvos falsos e mede todo módulo contra
  eles. Dono da cobertura do corpus, que hoje é de 1 módulo em 19. Entra como
  Construtor quando a issue é de cobertura, e o resto da rodada segue igual.
- **`thursec-ui`** — cuida do relatório HTML e da TUI. Regra própria: toda
  mudança regenera `docs/exemplos/relatorio.html` e commita, porque quem avalia
  UI é um par de olhos, não um teste.

Os dois continuam passando pelo Adversário, pelo Revisor e pelos portões. Não
há atalho.

## Orçamento

Uma issue por rodada, uma rodada por noite. Se a fila estiver vazia, o loop
**não inventa trabalho** — ele para e avisa. Fila vazia é sinal para o Curador,
não convite para o Construtor.
