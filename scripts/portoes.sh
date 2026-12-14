#!/usr/bin/env bash
# Os cinco portões do ThurSec, em ordem, num comando só.
#
# Existe por causa de um erro real: o self-scan foi dado como verde tendo-se
# rodado só uma das duas categorias, e o CI pegou. Enquanto os portões forem
# cinco comandos decorados, alguém — pessoa ou agente — vai rodar quatro e
# reportar cinco. Aqui não dá: ou roda tudo, ou falha.
#
#   ./scripts/portoes.sh
#
# Localmente, aponte o interpretador do venv:
#   PY=.venv/bin/python ./scripts/portoes.sh

set -uo pipefail
cd "$(dirname "$0")/.."

PY="${PY:-python}"
EXCLUSOES="exclude=tests/*,DEMO.md,docs/*"
falhas=()

executa() {
  local nome="$1"; shift
  printf '\n\033[1m── %s ──\033[0m\n' "$nome"
  if "$@"; then
    printf '\033[32m✓ %s\033[0m\n' "$nome"
  else
    printf '\033[31m✗ %s\033[0m\n' "$nome"
    falhas+=("$nome")
  fi
}

executa "ruff"   "$PY" -m ruff check thursec tests
executa "mypy"   "$PY" -m mypy
executa "pytest" "$PY" -m pytest -q
executa "corpus" "$PY" -m pytest tests/test_corpus.py -q

# O self-scan: o ThurSec auditando o próprio repositório. As exclusões são as
# fixtures, que contêm segredos plantados de propósito. `-c` aceita uma
# categoria por execução, então são duas.
printf '\n\033[1m── self-scan ──\033[0m\n'
graves_total=0
quebrou=0
# Diretório próprio: o `mktemp -t` do macOS não preserva o sufixo, e o ThurSec
# decide o formato do relatório pela extensão do arquivo.
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
for categoria in deps_secrets config_audit; do
  saida="$tmpdir/selfscan-$categoria.json"
  if ! "$PY" -m thursec run . -c "$categoria" --opt "$EXCLUSOES" -o "$saida" >/dev/null; then
    printf '\033[31m✗ self-scan: o comando falhou em %s\033[0m\n' "$categoria"
    falhas+=("self-scan ($categoria)")
    quebrou=1
    continue
  fi
  graves="$("$PY" - "$saida" <<'PY'
import json, sys
achados = json.load(open(sys.argv[1]))["findings"]
graves = [f for f in achados if f["severity"] != "INFO"]
for f in graves:
    print(f"::error::[{f['severity']}] {f['title']}", file=sys.stderr)
print(len(graves))
PY
)"
  printf '  %s: %s achado(s) acima de INFO\n' "$categoria" "$graves"
  graves_total=$(( graves_total + graves ))
done
if [ "$graves_total" -eq 0 ] && [ "$quebrou" -eq 0 ]; then
  printf '\033[32m✓ self-scan\033[0m\n'
else
  printf '\033[31m✗ self-scan: %s achado(s) no próprio repositório\033[0m\n' "$graves_total"
  falhas+=("self-scan")
fi

printf '\n'
if [ ${#falhas[@]} -eq 0 ]; then
  printf '\033[32m\033[1mOs cinco portões estão verdes.\033[0m\n'
  exit 0
fi
printf '\033[31m\033[1mPortão(ões) vermelho(s): %s\033[0m\n' "${falhas[*]}"
printf 'Ver docs/LOOP.md — afrouxar um portão para passar PARA a rodada.\n'
exit 1
