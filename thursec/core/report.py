"""Reporting — turn collected findings into something a human hands over.

A report is what separates a toolkit from a product. We dedup by fingerprint,
sort by severity, and export to JSON (machine), Markdown (PRs/tickets) and a
self-contained HTML file (the client deliverable).
"""

from __future__ import annotations

import html
import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import quote

from .finding import Finding, Severity
from .i18n import L, Lf


def _sev_label(name: str) -> str:
    """Localized display label for a severity name (JSON keys stay canonical)."""
    return {
        "CRITICAL": L("Crítico", "Critical"),
        "HIGH": L("Alto", "High"),
        "MEDIUM": L("Médio", "Medium"),
        "LOW": L("Baixo", "Low"),
        "INFO": L("Informativo", "Info"),
    }.get(name.upper(), name.capitalize())


def collapse_rows(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupar as linhas do store como o relatório agrupa os achados.

    O store guarda tudo de propósito — é o que mantém o ``thursec diff``
    estável —, mas o painel é superfície de leitura: sem colapsar aqui, uma
    execução imprimia ALTO 1 no fim e o painel mostrava ALTO 3 para a mesma
    execução e o mesmo certificado.
    """
    grupos: dict[Any, dict[str, Any]] = {}
    ordem: list[Any] = []
    for f in findings:
        key = collapse_key(
            target=str(f.get("target", "")),
            metadata=f.get("metadata"),
            severity_level=int(f.get("severity_level", 0)),
            fingerprint=str(f.get("fingerprint", "")),
        )
        if not key:
            # Sem fingerprint nem dedup_key não há como dizer que duas linhas
            # são o mesmo defeito; agrupá-las pela chave vazia descartaria
            # achados distintos em silêncio.
            ordem.append(id(f))
            grupos[id(f)] = f
            continue
        atual = grupos.get(key)
        if atual is None:
            novo = dict(f)
            novo["metadata"] = dict(novo.get("metadata") or {})
            grupos[key] = novo
            ordem.append(key)
            continue
        # Mesmo critério de sobrevivente do relatório — menor id de módulo —
        # e o mesmo registro de quem mais viu, na mesma chave
        # (``metadata["also_seen_by"]``), para o painel não apresentar como
        # observação de um módulo só o que três encontraram.
        if str(f.get("module", "")) < str(atual.get("module", "")):
            vencedor, perdedor = dict(f), atual
            vencedor["metadata"] = dict(vencedor.get("metadata") or {})
        else:
            vencedor, perdedor = atual, f
        vistos = set(vencedor["metadata"].get("also_seen_by") or [])
        vistos.update((perdedor.get("metadata") or {}).get("also_seen_by") or [])
        vistos.add(str(perdedor.get("module", "")))
        vistos.discard(str(vencedor.get("module", "")))
        vencedor["metadata"]["also_seen_by"] = sorted(vistos)
        grupos[key] = vencedor
    return [grupos[k] for k in ordem]


def collapse_changes(changes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrupar mudanças de severidade por (alvo, título, de, para)."""
    grupos: dict[tuple, dict[str, Any]] = {}
    ordem: list[tuple] = []
    for c in changes:
        key = (
            str(c.get("target", "")),
            str(c.get("title", "")),
            str(c.get("from", "")),
            str(c.get("to", "")),
        )
        atual = grupos.get(key)
        if atual is None:
            grupos[key] = c
            ordem.append(key)
        elif str(c.get("module", "")) < str(atual.get("module", "")):
            grupos[key] = c
    return [grupos[k] for k in ordem]


def collapse_key(
    *,
    target: str,
    metadata: dict[str, Any] | None,
    severity_level: int,
    fingerprint: str,
) -> str:
    """A chave que diz quais achados descrevem o mesmo defeito.

    Vive fora do ``Report`` porque o painel lê linhas do SQLite, não objetos
    ``Finding``, e precisa agrupar do mesmo jeito: sem isso, uma execução
    terminava imprimindo ALTO 1 e o ``thursec dashboard`` mostrava ALTO 3 para
    a mesma execução e o mesmo certificado.

    A severidade entra de propósito: colapsar atravessando severidades deixaria
    o sobrevivente ser escolhido pelo nome do módulo e não pelo pior caso, e o
    achado mais grave sumiria do relatório enquanto seguia no histórico.
    """
    explicit = (metadata or {}).get("dedup_key")
    if not explicit:
        return fingerprint
    return f"{target}|{explicit}|{severity_level}"


SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)

# Todo nível de Severity precisa estar aqui; um teste confere.
SARIF_LEVELS: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


# Controles C0 que nenhum leitor de JSON/SARIF trata bem, menos tab, LF e CR.
_CONTROLES = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _texto_seguro(valor: Any, limite: int = 4000) -> str:
    """Texto que um leitor estrito de JSON e o code scanning aceitam.

    Três coisas que um arquivo varrido consegue injetar num relatório e que
    quebram o consumidor, não o ThurSec:

    * **surrogate solto** — ``json.dumps`` o escreve como ``\\udXXX`` e o
      resultado não é JSON válido para um parser estrito;
    * **NUL e outros controles** — passam pelo JSON e fazem o upload do code
      scanning ser recusado;
    * **campo gigante** — uma linha minificada de 2 MB não é informação, é o
      que estoura o limite de tamanho do upload.
    """
    texto = valor if isinstance(valor, str) else str(valor)
    # Ida e volta por UTF-8 troca surrogate solto por "?" em vez de estourar.
    texto = texto.encode("utf-8", "replace").decode("utf-8", "replace")
    texto = _CONTROLES.sub("", texto)
    return texto[:limite]


def _sarif_uri(raw: Any) -> str | None:
    """Caminho relativo seguro para ``artifactLocation.uri``, ou ``None``.

    Sem ``file://``, sem caminho absoluto, sem ``..``. Se não der para garantir
    isso, melhor não dar localização do que dar uma que vaza o layout da
    máquina de quem rodou.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    # Sem ``strip`` no caminho em si: espaço nas pontas faz PARTE do nome do
    # arquivo (comum em arquivo vindo de ZIP ou do Windows, e criável em
    # POSIX). Removê-lo apontava o alerta para um arquivo vizinho de nome
    # parecido — o revisor abria uma linha benigna, concluía que a ferramenta
    # errou, e o segredo de verdade seguia sem alerta.
    text = raw
    # A barra invertida só separa caminho onde ela de fato separa. Em POSIX
    # ``bs\\x.env`` é UM arquivo, e trocar por ``/`` inventava um diretório que
    # não existe; ``c:x.env`` é um nome de arquivo legítimo, e a regra de letra
    # de unidade descartava a localização dele.
    # Caminho absoluto do Windows é inequívoco em qualquer plataforma: letra de
    # unidade seguida de separador. Esse some sempre, porque leva o layout da
    # máquina junto. Já ``c:x.env``, sem separador depois dos dois pontos, é
    # nome de arquivo legítimo em POSIX — e a regra antiga descartava a
    # localização dele.
    if re.match(r"^[A-Za-z]:[\\/]", text):
        return None
    if os.name == "nt":
        text = text.replace("\\", "/")
    if "://" in text or text.startswith("/"):
        return None
    parts = [p for p in PurePosixPath(text).parts if p != "."]
    if not parts or ".." in parts:
        return None
    # Percent-encode por segmento: sem isso um ``#`` ou ``?`` no nome trunca a
    # uri no leitor, e um ``%2e%2e`` literal no nome volta a ser ``..`` depois
    # de decodificado — a travessia que a checagem acima acabou de barrar.
    #
    # Encoda os BYTES, não o texto. Um nome de arquivo que não é UTF-8 válido
    # chega aqui com surrogate solto (é como o ``os.walk`` devolve o byte cru,
    # por surrogateescape), e ``quote`` sobre o texto estourava
    # UnicodeEncodeError — relatório nenhum saía. O caminho de volta por
    # ``surrogateescape`` recupera os bytes originais, que é justamente o que
    # a RFC 3986 manda percent-encodar.
    return "/".join(quote(_bytes_do_segmento(p), safe="") for p in parts)


def _bytes_do_segmento(parte: str) -> bytes:
    """Os bytes de um segmento de caminho, sem nunca estourar.

    ``surrogateescape`` só sabe re-encodar U+DC80–U+DCFF, que é a faixa que o
    ``os.walk`` produz em POSIX. Qualquer outro surrogate solto — alcançável
    no Windows, que aceita surrogate desemparelhado em NTFS — ainda derrubava
    ``to_sarif()`` inteiro, e não só a localização daquele achado: o relatório
    todo deixava de sair por causa de um byte num nome de arquivo.
    """
    try:
        return parte.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return parte.encode("utf-8", "replace")


def _sarif_target(raw: Any) -> str:
    """O alvo sem o layout da máquina de quem rodou.

    Um caminho absoluto em ``properties.target`` leva o diretório pessoal do
    operador para dentro de um arquivo que sobe para o code scanning. Alvo de
    rede (host, URL) não tem esse problema e vai inteiro.
    """
    texto = _texto_seguro(raw, 512).strip()
    if not texto:
        return texto
    if texto.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", texto):
        return PurePosixPath(texto.replace("\\", "/")).name or "."
    return texto


def _tally(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s.name: c.get(s, 0) for s in reversed(Severity)}


@dataclass(slots=True)
class Report:
    engagement: str = "ad-hoc"
    findings: list[Finding] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def add(self, findings: list[Finding]) -> None:
        """Acrescentar achados, deduplicando por fingerprint — como sempre.

        O que *não* acontece aqui é o colapso por ``dedup_key``: ele é só de
        apresentação (ver :meth:`collapsed`). ``findings`` continua sendo a
        lista completa porque é ela que vai para o histórico em SQLite, e lá
        cada achado precisa do seu próprio fingerprint. Colapsar antes de
        salvar fazia o ``thursec diff`` anunciar como "desapareceu" o achado
        de um módulo que simplesmente foi absorvido por outro — e, como o
        sobrevivente depende da ordem de execução, uma execução por categoria
        e uma execução completa gravavam fingerprints diferentes para o mesmo
        defeito, produzindo um par apareceu/desapareceu a cada diff.
        """
        seen = {f.fingerprint for f in self.findings}
        for f in findings:
            if f.fingerprint not in seen:
                self.findings.append(f)
                seen.add(f.fingerprint)

    def collapsed(self) -> list[Finding]:
        """A visão de leitura: um defeito do alvo aparece uma vez só.

        O ``fingerprint`` inclui o módulo — tem de incluir, porque o histórico
        é indexado por ele — então um defeito do *alvo* que três módulos
        encontram na mesma execução aparecia três vezes e contava três vezes no
        resumo. Um certificado que não cobre o domínio é um problema, não três.
        Um achado pode declarar ``metadata["dedup_key"]`` e os homônimos são
        absorvidos, com os módulos restantes listados em ``also_seen_by``.

        O sobrevivente é escolhido pelo menor id de módulo, não por ordem de
        chegada: o ``fingerprint`` e o ``module`` do achado colapsado vão para
        o relatório JSON, e por ordem de chegada ``-c config_audit`` e uma
        execução completa gravariam módulos diferentes para o mesmo defeito.
        """
        groups: dict[str, list[Finding]] = {}
        order: list[str] = []
        for f in self.findings:
            key = self._key(f)
            if key not in groups:
                groups[key] = []
                order.append(key)
            groups[key].append(f)

        result: list[Finding] = []
        for key in order:
            members = groups[key]
            if len(members) == 1:
                result.append(members[0])
                continue
            winner = min(members, key=lambda f: f.module)
            # Cópia: o colapso é uma visão, não pode sujar o que vai para o
            # store nem alterar metadata de um achado já contabilizado.
            clone = replace(winner, metadata=dict(winner.metadata))
            others = sorted({f.module for f in members if f.module != winner.module})
            if others:
                clone.metadata["also_seen_by"] = others
            result.append(clone)
        return result

    @staticmethod
    def _key(finding: Finding) -> str:
        return collapse_key(
            target=finding.target,
            metadata=finding.metadata,
            severity_level=int(finding.severity),
            fingerprint=finding.fingerprint,
        )

    def sorted(self) -> list[Finding]:
        # Ordem TOTAL. Com a chave parando em ``target``, achados do mesmo
        # módulo sobre o mesmo alvo empatavam, e o desempate virava a ordem de
        # inserção — que vem do ``os.walk`` e muda entre máquinas e sistemas de
        # arquivos. Dois relatórios do mesmo repositório não batiam.
        return sorted(
            self.collapsed(),
            key=lambda f: (
                -int(f.severity),
                f.module,
                f.target,
                f.title,
                f.fingerprint,
            ),
        )

    def counts(self) -> dict[str, int]:
        return _tally(self.collapsed())

    # --- exporters ---------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps(
            {
                "engagement": self.engagement,
                "generated_at": self.generated_at.isoformat(),
                "summary": self.counts(),
                "findings": [f.to_dict() for f in self.sorted()],
            },
            indent=2,
        )

    def to_sarif(self) -> str:
        """SARIF 2.1.0, para code scanning e qualquer leitor do formato.

        Mapeamento de severidade (``level``): CRITICAL e HIGH -> ``error``;
        MEDIUM -> ``warning``; LOW e INFO -> ``note``.

        Um ``result`` por achado, na ordem de :meth:`sorted` (como o JSON).
        ``ruleId`` é ``"{módulo}/{metadata['rule']}"`` quando há regra, senão o
        id do módulo — independente de idioma. O fingerprint do achado vai em
        ``partialFingerprints``. Com ``metadata["file"]`` há ``physicalLocation``
        (uri relativa; ``region.startLine`` se houver ``line``); sem arquivo,
        não há ``locations`` e o alvo vai em ``properties``.

        Só sai a evidência que o módulo já redigiu; nada é recomputado aqui.

        Determinístico de ponta a ponta: sem timestamp, e a ordem de
        ``sorted()`` é total — antes o desempate vinha do ``os.walk`` e dois
        relatórios do mesmo repositório não batiam entre máquinas.

        Todo texto passa por :func:`_texto_seguro`, e ``properties.target`` por
        :func:`_sarif_target`: este arquivo sobe para o code scanning, então
        nem o conteúdo varrido nem o layout da máquina de quem rodou podem
        viajar junto.
        """
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in self.sorted():
            # Só uma regra em texto compõe o ruleId. ``rule`` vem do metadata
            # de um módulo e já chegou como dict: o f-string produzia um
            # ``ruleId`` com a repr do objeto dentro.
            rule = f.metadata.get("rule")
            rule_id = (
                f"{f.module}/{rule}"
                if isinstance(rule, str) and rule.strip()
                else f.module
            )
            rule_id = _texto_seguro(rule_id, 200)
            rules.setdefault(rule_id, {"id": rule_id})

            props: dict[str, Any] = {"module": f.module, "severity": f.severity.name}
            if f.recommendation:
                props["recommendation"] = _texto_seguro(f.recommendation)
            if f.evidence:
                props["evidence"] = _texto_seguro(f.evidence)
            if f.references:
                props["references"] = [_texto_seguro(r, 512) for r in f.references]

            texto = f"{f.title}\n\n{f.description}" if f.description else f.title
            result: dict[str, Any] = {
                "ruleId": rule_id,
                "level": SARIF_LEVELS[f.severity],
                "message": {"text": _texto_seguro(texto)},
                "partialFingerprints": {"thursec/fingerprint/v1": f.fingerprint},
            }
            uri = _sarif_uri(f.metadata.get("file"))
            if uri is None:
                props["target"] = _sarif_target(f.target)
            else:
                loc: dict[str, Any] = {"artifactLocation": {"uri": uri}}
                line = f.metadata.get("line")
                if isinstance(line, int) and not isinstance(line, bool) and line >= 1:
                    loc["region"] = {"startLine": line}
                result["locations"] = [{"physicalLocation": loc}]
            result["properties"] = props
            results.append(result)

        return json.dumps(
            {
                "version": SARIF_VERSION,
                "$schema": SARIF_SCHEMA,
                "runs": [
                    {
                        "tool": {
                            "driver": {"name": "ThurSec", "rules": list(rules.values())}
                        },
                        "results": results,
                    }
                ],
            },
            indent=2,
        )

    def to_markdown(self) -> str:
        # Uma vez só: ``sorted()`` e ``counts()`` refazem o agrupamento a cada
        # chamada, e este método as usava três vezes.
        findings = self.sorted()
        lines = [
            Lf("# Relatório ThurSec — {e}", "# ThurSec report — {e}", e=self.engagement),
            "",
            Lf(
                "_Gerado em {g}_",
                "_Generated {g}_",
                g=self.generated_at.isoformat(timespec="seconds"),
            ),
            "",
            L("## Resumo", "## Summary"),
            "",
            L("| Severidade | Quantidade |", "| Severity | Count |"),
            "| --- | --- |",
        ]
        for sev, n in _tally(findings).items():
            lines.append(f"| {_sev_label(sev)} | {n} |")
        lines += ["", L("## Achados", "## Findings"), ""]
        if not findings:
            lines.append(L("_Nenhum achado._", "_No findings._"))
        for f in findings:
            lines += [
                f"### [{_sev_label(f.severity.name)}] {f.title}",
                "",
                Lf("- **Módulo:** `{m}`", "- **Module:** `{m}`", m=f.module),
                Lf("- **Alvo:** `{t}`", "- **Target:** `{t}`", t=f.target),
            ]
            if f.description:
                lines += ["", f.description]
            if f.evidence:
                lines += [
                    "",
                    L("**Evidência:**", "**Evidence:**"),
                    "",
                    "```",
                    f.evidence.strip(),
                    "```",
                ]
            if f.recommendation:
                lines += [
                    "",
                    Lf(
                        "**Recomendação:** {r}",
                        "**Recommendation:** {r}",
                        r=f.recommendation,
                    ),
                ]
            if f.references:
                lines += ["", L("**Referências:**", "**References:**")] + [
                    f"- {r}" for r in f.references
                ]
            lines.append("")
        return "\n".join(lines)

    def to_html(self) -> str:
        rows = []
        colors = {
            "CRITICAL": "#7c1d1d", "HIGH": "#9a3412", "MEDIUM": "#854d0e",
            "LOW": "#1e3a5f", "INFO": "#334155",
        }
        for f in self.sorted():
            sev = f.severity.name
            rows.append(
                f"<tr><td><span class='sev' style='background:{colors[sev]}'>"
                f"{html.escape(_sev_label(sev))}</span></td>"
                f"<td>{html.escape(f.title)}</td>"
                f"<td><code>{html.escape(f.module)}</code></td>"
                f"<td><code>{html.escape(f.target)}</code></td>"
                f"<td>{html.escape(f.recommendation)}</td></tr>"
            )
        summary = " · ".join(
            f"{_sev_label(k)}: {v}" for k, v in self.counts().items()
        )
        return f"""<!doctype html>
<html lang="{L('pt-BR', 'en')}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(Lf('Relatório ThurSec — {e}', 'ThurSec report — {e}', e=self.engagement))}</title>
<style>
 body{{font:15px/1.5 system-ui,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}}
 .wrap{{max-width:1000px;margin:0 auto;padding:32px 16px}}
 h1{{margin:0 0 4px}} .meta{{color:#94a3b8;margin-bottom:24px}}
 table{{width:100%;border-collapse:collapse}}
 th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid #1e293b;vertical-align:top}}
 th{{color:#94a3b8;font-size:13px;text-transform:uppercase;letter-spacing:.04em}}
 .sev{{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}}
 code{{background:#1e293b;padding:1px 5px;border-radius:3px;font-size:13px}}
</style></head><body><div class="wrap">
<h1>{L('Relatório ThurSec', 'ThurSec report')}</h1>
<div class="meta">{html.escape(self.engagement)} — {L('gerado em', 'generated')}
{html.escape(self.generated_at.isoformat(timespec='seconds'))}<br>{html.escape(summary)}</div>
<table><thead><tr><th>{L('Severidade', 'Severity')}</th><th>{L('Achado', 'Finding')}</th><th>{L('Módulo', 'Module')}</th><th>{L('Alvo', 'Target')}</th><th>{L('Recomendação', 'Recommendation')}</th></tr></thead>
<tbody>{''.join(rows) or f'<tr><td colspan=5>{L("Nenhum achado.", "No findings.")}</td></tr>'}</tbody></table>
</div></body></html>"""
