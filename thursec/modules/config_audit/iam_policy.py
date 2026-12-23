"""IAM policy audit — static reading of policy JSON files — pure stdlib.

SCOPE / BOUNDARY (read this first)
----------------------------------
This module reads IAM policy documents that already sit **on disk** (a file, or
a directory of ``.json`` files) and judges what the statements grant. It sends
no packet to anyone: no AWS call, no DNS, no socket. That is why it is PASSIVE
and does not go through the scope gate. The subject is a local path, not a
network target; given a hostname, or any path that does not exist, it stays
silent.

Accepted shapes: a bare policy document (``{"Version", "Statement"}``) and the
envelope that ``aws iam get-policy-version`` returns
(``{"PolicyVersion": {"Document": {...}}}``).

What it checks (only ``"Effect": "Allow"`` statements; ``Action`` and
``Resource`` may be a string or a list)
------------------------------------------------------------------------
1. ``Action`` containing the bare ``"*"`` together with ``Resource`` ``"*"`` —
   full administrator on every resource. CRITICAL. A partial wildcard such as
   ``s3:Get*`` is *not* this: it is how read-only policies are written.
2. ``NotAction`` — "everything except these", so the grant grows silently every
   time AWS launches a service. HIGH, whatever the ``Resource``.
3. ``iam:*`` (or ``*:*``) — control over identities and permissions, which is
   a path to administrator even when nothing else is granted. HIGH.

Out of this cut: ``Principal: "*"``, ``sts:AssumeRole`` and Terraform (``.tf``).

Directory scans honour ``--opt exclude=`` like the other tree-walking modules
(the repository's own fixtures are deliberately bad policies).

Behaviour on unreadable input
-----------------------------
An explicitly named file that is not valid JSON, or has no ``Statement``, yields
one INFO "file ignored" (never an exception). While walking a *directory* those
files are skipped silently: a repository is full of ``package.json`` and
``tsconfig.json`` that are not policies, and reporting each would be noise.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ...core.context import RunContext
from ...core.finding import Finding, Severity
from ...core.i18n import L, Lf
from ...core.module import Category, Intensity, Module
from ...core.paths import is_excluded, parse_excludes

# Do not read arbitrarily large files into memory; real policies are < 10 KB.
_MAX_BYTES = 1_000_000
_MAX_FILES = 5000
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
_EVIDENCE_LIMIT = 1500
_DOC = "https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege"
_NOTACTION_DOC = (
    "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html"
)


class IamPolicy(Module):
    id = "config_audit.iam_policy"
    category = Category.CONFIG_AUDIT
    intensity = Intensity.PASSIVE

    @property
    def name(self) -> str:
        return L("Auditoria de políticas IAM", "IAM policy audit")

    @property
    def description(self) -> str:
        return L(
            "Lê políticas IAM (.json) em disco e aponta statements Allow com "
            "Action \"*\" em Resource \"*\", NotAction e iam:*. Passiva: não "
            "envia nada à AWS nem à rede. Informe um arquivo ou diretório.",
            "Read IAM policy (.json) files on disk and flag Allow statements "
            "with Action \"*\" on Resource \"*\", NotAction, and iam:*. Passive: "
            "sends nothing to AWS or the network. Give it a file or directory.",
        )

    async def run(self, ctx: RunContext) -> list[Finding]:
        raw = str(ctx.options.get("path") or ctx.target or "").strip()
        if not raw:
            return []
        try:
            path = Path(raw).expanduser()
            if path.is_file():
                return self._audit_file(ctx, path, explicit=True)
            if not path.is_dir():
                return []  # a hostname or a missing path: not our subject
        except (OSError, ValueError):
            return []

        excludes = parse_excludes(ctx.options.get("exclude"))
        findings: list[Finding] = []
        seen = 0
        for root, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(files):
                if not fname.lower().endswith(".json"):
                    continue
                full = Path(root) / fname
                if is_excluded(full.relative_to(path).as_posix(), excludes):
                    continue
                seen += 1
                if seen > _MAX_FILES:
                    return findings
                findings.extend(self._audit_file(ctx, full, explicit=False))
        return findings

    # --- one file ----------------------------------------------------------
    def _audit_file(self, ctx: RunContext, path: Path, *, explicit: bool) -> list[Finding]:
        statements = _load_statements(path)
        if statements is None:
            return [self._ignored(ctx, path)] if explicit else []
        findings: list[Finding] = []
        for idx, stmt in enumerate(statements):
            findings.extend(self._audit_statement(ctx, path, idx, stmt))
        return findings

    def _audit_statement(
        self, ctx: RunContext, path: Path, idx: int, stmt: dict[str, Any]
    ) -> list[Finding]:
        if stmt.get("Effect") != "Allow":
            return []
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        where = f"{path} (Statement[{idx}])"
        evidence = _evidence(where, stmt)
        meta = {"file": str(path), "statement_index": idx}
        out: list[Finding] = []

        admin = "*" in actions and "*" in resources
        if admin:
            out.append(
                ctx.finding(
                    self.id,
                    L(
                        'Statement Allow com Action "*" em Resource "*"',
                        'Allow statement with Action "*" on Resource "*"',
                    ),
                    Severity.CRITICAL,
                    description=L(
                        "Este statement concede todas as ações em todos os "
                        "recursos: quem assumir esta política é administrador "
                        "da conta.",
                        "This statement grants every action on every resource: "
                        "whoever holds this policy is an account administrator.",
                    ),
                    evidence=evidence,
                    recommendation=L(
                        'Troque Action "*" pela lista das ações que a carga de '
                        'trabalho realmente chama (veja o IAM Access Analyzer / '
                        'último acesso) e Resource "*" pelos ARNs específicos.',
                        'Replace Action "*" with the list of actions the '
                        "workload actually calls (see IAM Access Analyzer / "
                        'last-accessed data) and Resource "*" with the specific '
                        "ARNs.",
                    ),
                    references=[_DOC],
                    metadata=meta,
                )
            )

        if "NotAction" in stmt:
            out.append(
                ctx.finding(
                    self.id,
                    L(
                        "Statement Allow com NotAction",
                        "Allow statement with NotAction",
                    ),
                    Severity.HIGH,
                    description=L(
                        "Allow + NotAction concede tudo, exceto o que está "
                        "listado, e passa a conceder também todo serviço ou "
                        "ação que a AWS lançar depois.",
                        "Allow + NotAction grants everything except what is "
                        "listed, and so also grants every service or action AWS "
                        "launches later.",
                    ),
                    evidence=evidence,
                    recommendation=L(
                        "Reescreva o statement com Action listando só as ações "
                        "necessárias. Reserve NotAction para statements Deny "
                        "usados como barreira.",
                        "Rewrite the statement with Action listing only the "
                        "actions needed. Keep NotAction for Deny statements "
                        "used as guardrails.",
                    ),
                    references=[_NOTACTION_DOC],
                    metadata=meta,
                )
            )

        sensitive = [a for a in actions if a.lower() in ("iam:*", "*:*")]
        if sensitive and not admin:
            out.append(
                ctx.finding(
                    self.id,
                    Lf(
                        'Statement Allow com a ação "{a}"',
                        'Allow statement with action "{a}"',
                        a=sensitive[0],
                    ),
                    Severity.HIGH,
                    description=L(
                        "Controle total sobre o IAM permite criar usuários, "
                        "chaves e políticas: é um caminho direto para "
                        "administrador, mesmo sem nenhuma outra permissão.",
                        "Full control of IAM allows creating users, keys and "
                        "policies: it is a direct path to administrator even "
                        "with no other permission.",
                    ),
                    evidence=evidence,
                    recommendation=L(
                        "Substitua iam:* pelas ações IAM exatas necessárias "
                        "(por exemplo iam:GetRole, iam:ListRoles), restrinja o "
                        "Resource aos ARNs de IAM em questão e, para quem "
                        "administra identidades, use um permissions boundary.",
                        "Replace iam:* with the exact IAM actions required "
                        "(for example iam:GetRole, iam:ListRoles), restrict "
                        "Resource to the IAM ARNs concerned and, for identity "
                        "admins, apply a permissions boundary.",
                    ),
                    references=[_DOC],
                    metadata=meta,
                )
            )
        return out

    def _ignored(self, ctx: RunContext, path: Path) -> Finding:
        return ctx.finding(
            self.id,
            L("Arquivo ignorado: não é uma política IAM", "File ignored: not an IAM policy"),
            Severity.INFO,
            description=L(
                "O arquivo não é JSON válido ou não tem 'Statement'.",
                "The file is not valid JSON or has no 'Statement'.",
            ),
            evidence=str(path),
            metadata={"file": str(path)},
        )


# --- helpers ---------------------------------------------------------------
def _as_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _evidence(where: str, stmt: dict[str, Any]) -> str:
    text = json.dumps(stmt, indent=2, ensure_ascii=False)
    if len(text) > _EVIDENCE_LIMIT:
        text = text[:_EVIDENCE_LIMIT] + "\n... (truncated)"
    return f"{where}\n{text}"


def _load_statements(path: Path) -> list[dict[str, Any]] | None:
    """Return the policy's statements, or None if the file is not a policy."""
    try:
        if path.stat().st_size > _MAX_BYTES:
            return None
        doc: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # UnicodeDecodeError and JSONDecodeError are ValueErrors
        return None
    return _statements_of(doc)


def _statements_of(doc: object) -> list[dict[str, Any]] | None:
    if isinstance(doc, dict) and isinstance(doc.get("PolicyVersion"), dict):
        doc = doc["PolicyVersion"].get("Document")
    if isinstance(doc, str):  # get-policy-version via API can URL-encode it
        try:
            doc = json.loads(unquote(doc))
        except ValueError:
            return None
    if not isinstance(doc, dict):
        return None
    stmt = doc.get("Statement")
    if isinstance(stmt, dict):
        stmt = [stmt]
    if not isinstance(stmt, list):
        return None
    return [s for s in stmt if isinstance(s, dict)]
