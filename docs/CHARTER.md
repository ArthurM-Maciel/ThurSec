# Carta do ThurSec

> Todo agente lê este arquivo antes de agir. Em qualquer conflito entre uma
> issue e esta carta, a carta vence e a issue é contestada, não executada.

## Para quem

**Um operador: Arthur Maciel, SRE/segurança na Raiô Benefícios.** Não é um time,
não é um pentester contratado, não é um usuário genérico de internet. Toda
decisão de produto se resolve perguntando o que *ele* faria com a saída numa
segunda-feira de manhã.

## O que conta como sucesso

**Ele roda a ferramenta sem alguém pedir, e o resultado muda uma decisão dele.**

Essa é a régua inteira. Não é número de módulos, não é cobertura de teste, não é
estrelas no GitHub. Se uma semana passa sem uma entrada nova em `DOGFOOD.md`, o
produto não avançou — mesmo que dez PRs tenham sido mesclados.

## O teste de todo achado

Um achado só se justifica se passa nas três perguntas, nesta ordem:

1. **É real?** Existe evidência verificável no achado, não inferência.
2. **É meu?** Está em infra que o Arthur administra ou num repo da Raiô.
3. **Dá pra agir hoje?** A recomendação é um passo concreto, não "considere revisar".

Achado que falha em qualquer uma é ruído. **Ruído é pior que ausência**, porque
custa atenção e ensina o operador a ignorar a ferramenta — que é exatamente o
estado em que o ThurSec está hoje.

## Alvos de primeira classe

A direção de produto é a stack que o Arthur já administra:

| Alvo | Por quê |
| --- | --- |
| **AWS** — IAM, S3, security groups, EKS | É o que ele opera todo dia |
| **Terraform** — plan e state | Onde o erro nasce, antes de virar infra |
| **Cognito** | Autenticação da Raiô, e pouca ferramenta olha isso |
| **Supabase** | Já existe `config_audit.supabase_audit`; aprofundar |
| **Repos da Raiô** | `secret_scan` e `dep_audit` já servem; afinar precisão |

## Não-objetivos

Escrito para ser citado quando alguém propuser o contrário:

- **Não é um toolkit de pentest genérico.** Se a resposta para "quem usa isso" é
  "um pentester qualquer", está fora.
- **Não reimplementa nmap, nuclei ou trivy.** O ThurSec orquestra e julga; o
  diferencial é o scope gate, o achado estruturado e o relatório, não o scanner.
- **Nada de DoS, phishing/captura de credencial, RAT ou evasão.** Já está no
  README e continua valendo.
- **Nenhum módulo de detecção sem fixture capturada de artefato real.** Fixture
  inventada produz módulo que detecta coisa que não existe.
- **Nenhuma chamada à AWS fora de teste com resposta gravada.** O agente constrói
  contra fixture; a validação ao vivo é do Arthur, com `--profile raio`.
- **Nunca apontar um módulo para ambiente da Raiô.** Nem ativo, nem passivo, nem
  "só para conferir". Varredura contra infra da Raiô acende GuardDuty, WAF e
  SIEM, e alerta de segurança acorda gente de plantão — um falso alarme gerado
  por um agente autônomo queima a confiança que este projeto existe para
  construir. **Quem aponta para a Raiô é o Arthur, uma execução por vez.**

## A regra de ouro

**Módulo que produz mais ruído que sinal é retirado, não ajustado.** Remover um
módulo é progresso e deve ser comemorado no CHANGELOG como tal.

## A régua numérica

O corpus dourado (`tests/corpus/`) é a função de aptidão. Os portões:

- **Precisão ≥ 0.90** — dos achados emitidos, quantos o corpus confirma.
- **Revocação ≥ 0.80** — dos achados plantados, quantos foram encontrados.
- **Todo falso positivo relatado em `DOGFOOD.md` vira fixture** antes de ser
  corrigido. É assim que o corpus cresce e a regressão fica impossível.

Essas réguas só sobem. Baixar um limiar não é uma correção — é a issue falhando.
