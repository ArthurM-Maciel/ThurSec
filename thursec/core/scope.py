"""Scope gate — ThurSec never touches a target that isn't authorized.

This is the feature that makes ThurSec a professional tool rather than a
"point it at anything" script: active modules must declare their target, and
the engine refuses to run them unless that target matches an explicit,
operator-provided scope. Out-of-scope scanning is one of the fastest ways to
turn an authorized engagement into an illegal one — so we make authorization a
hard precondition, not a reminder in the docs.

Scope is loaded from a YAML file the operator writes, e.g.::

    engagement: "Acme Corp - Q4 external pentest"
    authorized_by: "jane@acme.example (CISO)"
    expires: 2026-12-31
    targets:
      - "*.acme.example"
      - "203.0.113.0/24"
      - "10.0.0.5"
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from .i18n import Lf
from .target import split_authority


class ScopeError(Exception):
    """Raised when an action is attempted outside the authorized scope."""


def _parse_date(value: object) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value).strip())


@dataclass(slots=True)
class Scope:
    """An authorization boundary for one engagement."""

    engagement: str
    authorized_by: str
    targets: list[str] = field(default_factory=list)
    expires: date | None = None

    # --- loading -----------------------------------------------------------
    @classmethod
    def from_file(cls, path: str | Path) -> Scope:
        import yaml  # local import keeps PyYAML optional until scope is used

        p = Path(path)
        if not p.exists():
            raise ScopeError(Lf("Arquivo de escopo não encontrado: {p}", "Scope file not found: {p}", p=p))
        data = yaml.safe_load(p.read_text()) or {}

        missing = [k for k in ("engagement", "authorized_by", "targets") if not data.get(k)]
        if missing:
            raise ScopeError(
                Lf(
                    "Arquivo de escopo {p} está sem o(s) campo(s) obrigatório(s): {fields}",
                    "Scope file {p} is missing required field(s): {fields}",
                    p=p,
                    fields=", ".join(missing),
                )
            )

        scope = cls(
            engagement=str(data["engagement"]),
            authorized_by=str(data["authorized_by"]),
            targets=[str(t).strip() for t in data["targets"] if str(t).strip()],
            expires=_parse_date(data.get("expires")),
        )
        if not scope.targets:
            raise ScopeError(Lf("Arquivo de escopo {p} não lista alvos.", "Scope file {p} lists no targets.", p=p))
        return scope

    # --- checks ------------------------------------------------------------
    @property
    def is_expired(self) -> bool:
        return self.expires is not None and date.today() > self.expires

    def contains(self, target: str) -> bool:
        """True if ``target`` (host, ip, or url host) is in scope."""
        host = _host_of(target)
        return any(_match(host, entry) for entry in self.targets)

    def enforce(self, target: str) -> None:
        """Raise ScopeError unless ``target`` is authorized and scope is valid."""
        if self.is_expired:
            raise ScopeError(
                Lf(
                    "O escopo do engajamento {engagement!r} expirou em {expires}.",
                    "Scope for engagement {engagement!r} expired on {expires}.",
                    engagement=self.engagement,
                    expires=self.expires,
                )
            )
        if not self.contains(target):
            raise ScopeError(
                Lf(
                    "O alvo {target!r} NÃO está no escopo autorizado "
                    "({engagement!r}). Recusando a execução. "
                    "Adicione-o ao arquivo de escopo apenas se você estiver "
                    "autorizado a testá-lo.",
                    "Target {target!r} is NOT in the authorized scope "
                    "({engagement!r}). Refusing to run. "
                    "Add it to the scope file only if you are authorized to test it.",
                    target=target,
                    engagement=self.engagement,
                )
            )

    def summary(self) -> str:
        exp = f", expires {self.expires}" if self.expires else ""
        return (
            f"{self.engagement} — authorized by {self.authorized_by}{exp} "
            f"({len(self.targets)} target pattern(s))"
        )


def _host_of(target: str) -> str:
    """Extract the host from a bare host, host:port, or URL.

    Usa a mesma extração que ``core.target``, e não uma cópia: o gate de escopo
    autoriza um host e os módulos conectam em outro se as duas leituras
    divergirem. Foi o que aconteceu com ``admin:senha@alvo`` — o escopo via o
    host ``admin`` e os módulos falavam com ``alvo``.
    """
    t = target.strip()
    # Uma rede continua sendo comparada como rede (``_match`` resolve
    # contenção de faixa em faixa): extrair "host" dela descartaria o prefixo
    # e alargaria a autorização.
    try:
        rede = ipaddress.ip_network(t, strict=False)
    except ValueError:
        rede = None
    if rede is not None:
        # Normalizado, como fazem ``validate_target`` e ``parse_endpoint``:
        # um IPv6 em caixa alta não pode sair daqui diferente do que os
        # módulos vão usar.
        return str(rede) if "/" in t else str(rede.network_address)
    host, _ = split_authority(t)
    return host


def _match(host: str, entry: str) -> bool:
    """Match a host against a scope entry (glob, exact, or CIDR/IP)."""
    # CIDR or single IP entry
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        net = None
    if net is not None:
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            pass
        # Alvo escrito como faixa: só autorizado se estiver inteiro dentro da
        # faixa autorizada. Comparar como endereço levantava ValueError e
        # devolvia False, então ``--scope`` com ``10.0.0.0/24`` recusava
        # ``thursec run 10.0.0.0/24`` — o alvo que o arquivo autoriza
        # literalmente, no módulo (recon.nmap) para o qual faixas existem.
        try:
            alvo = ipaddress.ip_network(host, strict=False)
        except ValueError:
            return False  # host não é IP nem faixa, entrada é rede => sem match
        if alvo.version != net.version:
            return False
        # Garantido pela linha acima que as duas são da mesma versão; o mypy não
        # consegue estreitar a união a partir do atributo ``.version``.
        return alvo.subnet_of(net)  # type: ignore[arg-type]
    # hostname glob (case-insensitive). Unlike fnmatch, '*' matches a single
    # label only (it does not cross '.'), so '*.lab.example' authorizes
    # 'a.lab.example' but NOT 'deep.sub.lab.example' — a deliberately tight
    # authorization boundary. '?' matches one non-dot character.
    return _glob_to_regex(entry.lower()).fullmatch(host.lower()) is not None


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(r"[^.]*")
        elif ch == "?":
            out.append(r"[^.]")
        else:
            out.append(re.escape(ch))
    return re.compile("".join(out))


def check_all(scope: Scope, targets: Iterable[str]) -> list[str]:
    """Return the subset of ``targets`` that are out of scope (for pre-flight)."""
    return [t for t in targets if not scope.contains(t)]
