"""Local secret scanner — grep a repo/directory for leaked credentials.

Passive by design: it only reads files on disk, never touches a network target,
so it needs no scope gate. The goal is to catch the classic "oops, committed an
API key" before it ships — AWS keys, private keys, cloud/API tokens, JWTs, and
generic high-entropy ``secret = "..."`` assignments.

Everything here is pure stdlib (os/pathlib/re/math) and failure-tolerant: an
unreadable or binary file is skipped, never fatal. Evidence is always redacted
so running the scanner doesn't itself write the secret into a report.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from pathlib import Path

from ...core.context import RunContext
from ...core.finding import Finding, Severity
from ...core.i18n import L, Lf
from ...core.module import Category, Intensity, Module
from ...core.paths import is_excluded, parse_excludes

# Directories we never descend into: VCS metadata, vendored deps, build output,
# virtualenvs, caches. Scanning them is slow and all noise.
_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".tox",
        ".idea",
        ".gradle",
        "target",
        "vendor",
    }
)

# Skip anything bigger than this — real secrets live in config/source, not in
# multi-megabyte blobs, and reading them just wastes time.
_MAX_FILE_BYTES = 1_000_000
# How much of a file we sniff to decide "is this binary?".
_SNIFF_BYTES = 1024

# --- detection rules -------------------------------------------------------
# Each rule: (name, compiled regex, severity). Deliberately a flat, ordered list
# so adding a new credential type is a one-line change. Group 1 (when present)
# is the sensitive value used for redaction; otherwise the whole match is used.
_RULES: list[tuple[str, re.Pattern[str], Severity]] = [
    (
        "AWS Access Key ID",
        re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})\b"),
        Severity.HIGH,
    ),
    (
        "AWS Secret Access Key",
        # As aspas são opcionais: a forma canônica num .env
        # (AWS_SECRET_ACCESS_KEY=...) e em YAML não usa aspas, e eram
        # justamente os dois lugares mais prováveis de um vazamento real.
        # Exige-se aspa OU separador (= :) para não casar prosa solta.
        re.compile(
            r"(?i)aws(?:.{0,20})?(?:secret|private)(?:.{0,20})?"
            r"(?:['\"]|[:=]\s*['\"]?)([A-Za-z0-9/+=]{40})"
        ),
        Severity.CRITICAL,
    ),
    (
        "Private Key (PEM)",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        Severity.CRITICAL,
    ),
    (
        "Google API Key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        Severity.HIGH,
    ),
    (
        "Slack Token",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        Severity.HIGH,
    ),
    (
        "GitHub Token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36})\b"),
        Severity.HIGH,
    ),
    (
        "Slack Webhook URL",
        re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"),
        Severity.HIGH,
    ),
    (
        "JSON Web Token (JWT)",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        Severity.HIGH,
    ),
    (
        "Generic high-entropy secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|access[_-]?key|"
            r"client[_-]?secret|auth)\b\s*[:=]\s*['\"]([^'\"]{16,})['\"]"
        ),
        Severity.HIGH,
    ),
]

# For the generic rule we require real randomness to cut false positives such as
# ``password = "changeme-in-production"``.
_MIN_ENTROPY_BITS = 3.5
_GENERIC_RULE_NAME = "Generic high-entropy secret"

# A entropia sozinha não basta, e o corpus provou: ``REPLACE_ME_BEFORE_DEPLOY``
# tem 24 caracteres e 13 símbolos distintos, então passa folgado dos 3.5 bits e
# era reportado como HIGH num ``.env.example`` — o arquivo mais comum que existe
# num repositório. Um placeholder não se denuncia pela *forma*, e sim pelo
# *texto*: ele literalmente pede para ser trocado.
#
# Isto vale só para a regra genérica. As regras de formato (AWS, GitHub, Slack)
# identificam a credencial pela estrutura e seguem valendo por si.
_PLACEHOLDER_SHAPE = re.compile(r"^(?:<.*>|\$\{.*\}|\{\{.*\}\}|%[A-Za-z_]+%)$")
_PLACEHOLDER_WORDS = re.compile(
    r"(?i)(?:\breplace\b|\bchange[_\-]?me\b|\bplaceholder\b|\bexample\b|"
    r"\bsample\b|\bdummy\b|\bfake\b|\btodo\b|\bfixme\b|\bx{3,}\b|"
    r"\byour[_\-]|\bmy[_\-]secret\b|\binsert[_\-]|"
    r"\btroque\b|\bpreencha\b|\bseu[_\-]|\bsua[_\-]|\baqui\b)"
)


# A AWS publica credenciais de exemplo na própria documentação, e todas terminam
# em EXAMPLE/EXAMPLEKEY — é a convenção dela. Elas não autenticam em conta
# nenhuma, então marcá-las não é achado: é ruído em todo repositório que
# documenta AWS. Foi o próprio self-scan do ThurSec que expôs isto, marcando o
# exemplo dentro do docstring deste arquivo.
#
# A chance de uma chave real de 16 caracteres terminar exatamente em "EXAMPLE"
# é de (1/36)^7, ou uma em 78 bilhões.
_EXEMPLO_DOCUMENTADO = re.compile(r"(?i)example(?:key)?$")


def _is_known_example(value: str) -> bool:
    """Credencial publicada em documentação não é credencial vazada."""
    return bool(_EXEMPLO_DOCUMENTADO.search(value.strip()))


def _is_placeholder(value: str) -> bool:
    """Um valor que pede para ser substituído não é um segredo vazado.

    Pela carta do projeto, ruído é pior que ausência: um achado falso num
    ``.env.example`` ensina o operador a ignorar o módulo inteiro.
    """
    v = value.strip()
    return bool(_PLACEHOLDER_SHAPE.match(v) or _PLACEHOLDER_WORDS.search(v))


class SecretScan(Module):
    id = "deps_secrets.secret_scan"
    name = L("Varredura local de segredos", "Local secret scan")
    category = Category.DEPS_SECRETS
    intensity = Intensity.PASSIVE
    description = L(
        "Varre recursivamente um diretório/repo local em busca de credenciais "
        "vazadas (chaves de API, tokens, chaves privadas) usando regras de regex "
        "nomeadas.",
        "Recursively scan a local directory/repo for leaked credentials "
        "(API keys, tokens, private keys) using named regex rules.",
    )

    async def run(self, ctx: RunContext) -> list[Finding]:
        root = Path(ctx.target.strip() or ".").expanduser()
        findings: list[Finding] = []

        if not root.exists():
            findings.append(
                ctx.finding(
                    self.id,
                    L("Alvo de varredura não existe", "Scan target does not exist"),
                    Severity.INFO,
                    description=Lf(
                        "O caminho {root} não foi encontrado; nada a varrer.",
                        "Path {root} was not found; nothing to scan.",
                        root=str(root),
                    ),
                )
            )
            return findings

        base = root if root.is_dir() else root.parent
        files = [root] if root.is_file() else _walk(root)
        excludes = parse_excludes(ctx.options.get("exclude"))

        for path in files:
            rel = _relpath(path, base)
            if is_excluded(rel, excludes):
                continue
            # ``_value`` fica sem uso enquanto a identidade do achado não
            # distingue dois segredos do mesmo tipo (ver a limitação logo
            # abaixo e a #35). O gerador segue devolvendo-o porque é dele
            # que qualquer separador vai sair.
            for lineno, evidencia, name, _value, sev in _scan_file(path):
                # LIMITAÇÃO CONHECIDA, em aberto na #35: a identidade do achado
                # sai do título, então duas credenciais do mesmo tipo no mesmo
                # arquivo colapsam numa só em ``Report.add`` e a segunda não
                # aparece no relatório. Três separadores foram tentados e os
                # três falharam de formas diferentes — número da linha quebra a
                # identidade a cada edição do arquivo, e hash do valor é
                # constante para PEM (que não tem grupo de captura), colide em
                # 24 bits e vira oráculo para segredo de baixa entropia.
                # Escolher o separador é decisão de contrato, não de detector.
                findings.append(
                    ctx.finding(
                        self.id,
                        L(
                            f"Possível {name} em {rel}",
                            f"Possible {name} in {rel}",
                        ),
                        sev,
                        description=L(
                            f"Uma string correspondente a '{name}' foi encontrada "
                            f"em {rel} na linha {lineno}.",
                            f"A string matching '{name}' was found in {rel} "
                            f"at line {lineno}.",
                        ),
                        evidence=evidencia,
                        recommendation=L(
                            "Revogue/rotacione a credencial imediatamente, remova-a "
                            "do arquivo e expurgue-a do histórico de controle de "
                            "versão (ex.: git filter-repo / BFG). Guarde segredos "
                            "em um gerenciador de segredos ou no ambiente, nunca no "
                            "código.",
                            "Revoke/rotate the credential immediately, remove it "
                            "from the file, and purge it from version-control "
                            "history (e.g. git filter-repo / BFG). Store secrets "
                            "in a secrets manager or environment, never in code.",
                        ),
                        metadata={"file": rel, "line": lineno, "rule": name},
                    )
                )
        return findings


# --- filesystem walk -------------------------------------------------------
def _walk(root: Path):
    """Yield candidate files under *root*, pruning skip-dirs and junk."""
    import os

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune in place so os.walk never descends into skipped trees.
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            yield Path(dirpath) / fname


def _relpath(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


# --- per-file scanning -----------------------------------------------------
def _scan_file(path: Path):
    """Yield (lineno, line, rule_name, value, severity) for each match.

    Never raises: anything unreadable/odd about the file ends the generator.
    """
    try:
        if not path.is_file() or path.is_symlink():
            return
        size = path.stat().st_size
        if size == 0 or size > _MAX_FILE_BYTES:
            return
        with path.open("rb") as fh:
            head = fh.read(_SNIFF_BYTES)
        if b"\x00" in head:  # binary heuristic: NUL byte in the first KB
            return
        text = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return

    for lineno, line in enumerate(text.splitlines(), start=1):
        achados: list[tuple[str, str, Severity]] = []
        for name, pattern, sev in _RULES:
            # finditer, não search: com ``search`` a segunda credencial do mesmo
            # tipo na mesma linha não era sequer vista.
            for m in pattern.finditer(line):
                value = m.group(m.lastindex) if m.lastindex else m.group(0)
                if name == _GENERIC_RULE_NAME and (
                    _entropy(value) < _MIN_ENTROPY_BITS or _is_placeholder(value)
                ):
                    continue
                # Vale para toda regra, inclusive as de formato: o que
                # identifica uma chave de exemplo da AWS é justamente o
                # formato válido.
                if _is_known_example(value):
                    continue
                achados.append((name, value, sev))
        if not achados:
            continue
        # Uma evidência por LINHA, não por achado: todos os achados da linha
        # compartilham a mesma, e recalculá-la por achado era quadrático.
        evidencia = _redigir(line, [v for _, v, _ in achados])
        for name, value, sev in achados:
            yield lineno, evidencia, name, value, sev


# --- helpers ---------------------------------------------------------------
def _entropy(s: str) -> float:
    """Shannon entropy (bits/char). Random tokens score high, words low."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _valores_sensiveis(line: str) -> list[str]:
    """Toda credencial detectável nesta linha, pelas mesmas regras da varredura.

    Separado de ``_scan_file`` porque a redação precisa conhecer a linha
    inteira, não só o achado que está sendo emitido.
    """
    encontrados: list[str] = []
    for name, pattern, _sev in _RULES:
        for m in pattern.finditer(line):
            value = m.group(m.lastindex) if m.lastindex else m.group(0)
            if name == _GENERIC_RULE_NAME and (
                _entropy(value) < _MIN_ENTROPY_BITS or _is_placeholder(value)
            ):
                continue
            if _is_known_example(value):
                continue
            encontrados.append(value)
    return encontrados


# Corpo de PEM: base64 contíguo longo o bastante para ser material de chave.
_CORPO_PEM = re.compile(r"[A-Za-z0-9+/]{32,}")

_PEM_INICIO = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)


def _redigir(line: str, valores: Iterable[str]) -> str:
    """A linha com toda credencial conhecida mascarada. Uma vez por linha.

    Chamar isto por achado era quadrático em achados na mesma linha, e o laço
    roda dentro de um módulo que o self-scan executa: uma linha minificada com
    milhares de casamentos travava a varredura por horas. Todo achado de uma
    linha compartilha a mesma evidência, então ela se calcula uma vez só.
    """
    line = line.strip()
    # O corte do PEM vem ANTES de mascarar, porque mascarar o cabeçalho
    # destrói o próprio marcador que o localiza.
    #
    # A regra de PEM casa só o cabeçalho, então o corpo da chave — que é a
    # chave — não entra no conjunto de valores e saía em claro na evidência.
    # Num .env de uma linha só, a forma mais comum de guardar PEM em variável
    # de ambiente, dava para reconstruir o escalar privado lendo o relatório.
    m = _PEM_INICIO.search(line)
    # Só quando há corpo DE VERDADE depois do cabeçalho. Marcar sempre fazia o
    # relatório afirmar que houve material de chave onde não houve — numa
    # guarda `if linha.startswith("-----BEGIN ...")`, num README que manda NÃO
    # commitar a chave, numa constante de teste. O revisor descartava esses em
    # dois segundos lendo a evidência; com a marca, precisa abrir o arquivo
    # para descobrir que a ferramenta mentiu. Ruído é pior que ausência.
    if m and _CORPO_PEM.search(line[m.end() :]):
        line = line[: m.end()] + L(
            " [corpo da chave omitido]", " [key body omitted]"
        )
    valores = set(valores)
    if not valores:
        return line[:200]
    # Do mais longo para o mais curto: mascarar antes um valor que seja prefixo
    # de outro deixaria o resto do mais longo em claro.
    for v in sorted(valores, key=len, reverse=True):
        line = line.replace(v, _mask(v))
    return line[:200]


def _redact_line(line: str, value: str) -> str:
    """A linha com **toda** credencial mascarada, não só a do próprio achado.

    e.g. ``AKIAIOSFODNN7EXAMPLE`` -> ``AKIA************MPLE`` — o bastante para
    localizar o segredo, nunca para usá-lo.

    Mascarar só o valor do achado deixava a linha

        AWS_ACCESS_KEY_ID=<chave> AWS_SECRET_ACCESS_KEY=<segredo>

    publicar o segredo em claro na evidência do achado da chave, e a chave em
    claro na evidência do achado do segredo. O README promete evidência
    redigida e o SARIF sobe para o code scanning do GitHub, então o vazamento
    não ficava num log local: virava dado publicado.
    """
    valores = set(_valores_sensiveis(line))
    if value:
        valores.add(value)
    return _redigir(line, valores)


def _mask(value: str) -> str:
    n = len(value)
    if n <= 8:
        # Too short to safely show any of it.
        return "*" * n
    head = value[:4]
    tail = value[-4:]
    return f"{head}{'*' * (n - 8)}{tail}"
