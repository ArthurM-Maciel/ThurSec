# Corpus dourado

O resto da suíte prova que o código **roda**. Isto prova que o achado está
**certo** — e é só isso que decide se um operador confia na ferramenta.

Cada caso mede duas coisas, e as duas reprovam o CI:

- **Precisão** (piso 0.90) — dos achados acima de INFO, quantos o gabarito
  confirma. Mede ruído.
- **Revocação** (piso 0.80) — dos achados plantados, quantos foram encontrados.
  Mede cegueira.

**Os pisos só sobem.** Baixar um para o CI passar é a mudança falhando, não o
piso estando errado — veja `docs/LOOP.md`, "Nunca automático".

## Anatomia de um caso

```
tests/corpus/cases/<nome>/
  manifest.yaml
  artifacts/        <- o alvo que o módulo recebe
```

```yaml
name: segredo-aws-env
origin: >-
  De onde veio o artefato. Campo obrigatório na prática: pela carta, nenhum
  módulo entra com fixture inventada, e este é o lugar onde isso se verifica.
modules: [deps_secrets.secret_scan]
scope: scope.yaml        # só se o módulo for ACTIVE/INTRUSIVE
expect:
  - module: deps_secrets.secret_scan
    title_matches: "AWS Access Key ID"   # regex, sem distinguir maiúsculas
    severity_at_least: HIGH
```

`title_matches` casa o **nome da regra**, não a frase inteira — assim o caso não
quebra quando o texto do achado muda de idioma.

## Os casos de precisão são os mais valiosos

Um caso com `expect: []` afirma que o ThurSec **não pode achar nada** naquele
artefato. São os mais difíceis de passar e os que mais protegem o produto:
pela carta, ruído é pior que ausência, porque ensina o operador a ignorar a
ferramenta — que é exatamente o estado do qual este projeto está saindo.

Os dois que já existem nasceram de falso positivo real:

- `falso-positivo-placeholders` — `api_key = "REPLACE_ME_BEFORE_DEPLOY"` era
  reportado como HIGH. A entropia não enxerga placeholder.
- `credencial-de-documentacao` — o self-scan marcava a credencial de exemplo da
  AWS dentro do docstring do próprio `secret_scan`.

## Nunca commite um literal com forma de credencial

O primeiro push deste corpus foi **recusado pelo Secret Scanning do GitHub**:
a fixture trazia um segredo da AWS escrito por extenso. A recusa estava certa.
Um literal com forma de credencial num repositório público tropeça em todo
scanner que existe, e clicar em "liberar esta exceção" treina exatamente o
reflexo que este projeto combate.

A saída não é enfraquecer a fixture — é **não guardá-la**. O arquivo guarda um
token e o manifesto declara a espécie:

```yaml
materialize:
  __CHAVE_AWS__: aws_access_key_id
  __SEGREDO_AWS__: aws_secret_access_key
```

Na execução, o harness copia os artefatos para um diretório temporário e troca
os tokens por valores gerados (`tests/support/credenciais.py`): formato válido,
determinísticos — então o teste não fica instável — e ausentes do histórico do
git. A cópia também protege o repositório de um módulo que escreva no alvo.

Espécie nova (token do GitHub, do Slack) entra em `GERADORES`, não no arquivo.

## Como um falso positivo vira caso

É o volante do projeto, e a ordem importa:

1. O falso positivo aparece (uso real, self-scan ou o agente Adversário).
2. **Primeiro** vira caso aqui, com `expect: []`, e o CI fica vermelho.
3. **Depois** o detector é corrigido.

Nessa ordem a regressão fica impossível. Na ordem inversa, você conserta e perde
a prova.

## Schema SARIF e golden (fora do corpus)

`tests/support/sarif-schema-2.1.0.json` é o schema oficial do OASIS, baixado sem
alteração de
`https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json`
(draft-04, referências internas; sha256
`c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`).
`tests/test_sarif.py` valida a saída com `jsonschema.Draft4Validator`. O golden
`tests/support/golden/segredo-aws-env.sarif` vem do `secret_scan` real sobre o
artefato deste caso, e é comparado estruturalmente; ele só contém o texto já
mascarado, nunca o valor do segredo.
