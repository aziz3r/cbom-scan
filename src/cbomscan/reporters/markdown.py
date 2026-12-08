"""Commentaire de Pull Request."""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..scanner import ScanResult
from .common import clean, coverage_warnings, files_summary, location, proof, score_text

MARKER = "<!-- cbom-scan-report -->"
MAX_ROWS = 30


def escape(value: str) -> str:
    """Neutralise HTML, Markdown et mentions issus du dépôt analysé."""
    value = clean(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    value = re.sub(r"([\\`*_\[\]|#~])", r"\\\1", value)
    return value.replace("@", "@⁠")


def _rows(findings: list[Finding], executed: bool) -> list[str]:
    lines = ["| Gravité | Règle | Localisation | Actif | Recommandation |",
             "|---|---|---|---|---|"]
    for finding in findings[:MAX_ROWS]:
        lines.append(
            f"| {finding.severity.label} | {finding.rule_id} | {escape(location(finding))} "
            f"| {escape(finding.asset.display_name)}"
            + (f" ({proof(finding)})" if executed and proof(finding) else "") +
            f" | {escape(finding.recommendation)} |")
    if len(findings) > MAX_ROWS:
        lines.append(f"\n*… {len(findings) - MAX_ROWS} autre(s) dans le rapport complet.*")
    return lines


def render(result: ScanResult) -> str:
    lines = [MARKER]
    if result.verdict == "passed":
        lines.append("## ✅ Contrôle cryptographique réussi")
    elif result.verdict == "partial":
        lines.append("## ⚠️ Contrôle cryptographique réussi avec réserves")
        lines.append(f"**Non vu par l'analyse :** {' ; '.join(result.gaps)}.")
    else:
        lines.append("## ❌ Échec du contrôle cryptographique")
        lines.append(f"**Motif :** {' ; '.join(result.gate.reasons)}.")
    lines.append("")
    lines.append(f"**Hygiène actuelle :** {score_text(result.scores.hygiene)} · "
                 f"**Préparation PQC :** {score_text(result.scores.pqc)}")
    lines.append("")

    violations = result.violations
    if violations:
        title = ("Nouvelles violations bloquantes" if result.has_baseline
                 else "Violations bloquantes")
        lines += [f"### {title}", "", *_rows(violations, bool(result.runtime)), ""]

    warnings = [f for f in result.active if f not in violations and f.status == "new"
                and f.severity not in {Severity.OK, Severity.INFO}]
    if warnings:
        title = "Autres nouvelles alertes (non bloquantes)" if result.has_baseline else "Avertissements"
        lines += [f"<details><summary>{title} : {len(warnings)}</summary>", ""]
        lines += [*_rows(warnings, bool(result.runtime)), "", "</details>", ""]

    if result.has_baseline:
        existing = sum(1 for f in result.active
                       if f.status == "existing" and f.severity not in {Severity.OK, Severity.INFO})
        if existing:
            lines.append(f"{existing} alerte(s) existaient déjà sur la branche de base et ne bloquent pas.")

    suppressed = [f for f in result.findings if f.suppressed]
    if suppressed:
        lines += ["", f"### ⚠️ Exceptions actives à relire : {len(suppressed)}", ""]
        for finding in suppressed[:MAX_ROWS]:
            lines.append(f"- {finding.rule_id} {escape(location(finding))} : "
                         f"{escape(finding.suppression_reason or '')}")

    quantum = sum(1 for f in result.active if f.quantum.value == "vulnerable")
    if result.gate.passed and quantum:
        lines += ["", f"> Autorisé à fusionner ne veut pas dire prêt pour le post-quantique : "
                      f"{quantum} usage(s) restent vulnérables."]

    blind = result.coverage.blind_spots
    if blind:
        lines += ["", f"### Zones aveugles à relire : {len(blind)}", ""]
        lines += [f"- {escape(f'{b.path}:{b.line}')} : {escape(b.reason)}" for b in blind[:10]]
        if len(blind) > 10:
            lines.append(f"- … {len(blind) - 10} autre(s) dans le rapport complet")

    notes = coverage_warnings(result)
    lines += ["", "<details><summary>Couverture de l'analyse</summary>", "", f"{files_summary(result)}.", ""]
    lines += [f"- {escape(n)}" for n in notes[:20]]
    lines += ["", "L'analyse statique ne voit pas la cryptographie construite à l'exécution.",
              "</details>", "", "Le fichier `cbom.json` complet est joint aux artefacts de la build.", ""]
    return "\n".join(lines)
