"""Rapport terminal (Rich)."""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .. import __version__
from ..models import Severity
from ..scanner import ScanResult
from .common import clean, coverage_warnings, files_summary, location, proof, score_text, status_text

STYLES = {
    Severity.CRITICAL: "bold red", Severity.HIGH: "red", Severity.MEDIUM: "dark_orange",
    Severity.QUANTUM: "yellow", Severity.REVIEW: "cyan", Severity.INFO: "dim",
    Severity.OK: "green",
}


def _bar(value: int | None) -> Text:
    if value is None:
        return Text("non évaluable", style="dim")
    filled = round(value / 5)
    style = "green" if value >= 80 else "yellow" if value >= 50 else "red"
    bar = Text("█" * filled, style=style)
    bar.append("░" * (20 - filled), style="dim")
    bar.append(f"  {score_text(value)}", style=f"bold {style}")
    return bar


def render(result: ScanResult, console: Console, show_all: bool = True) -> None:
    header = Text()
    header.append(f"CBOM-Scan v{__version__}", style="bold")
    header.append(" — audit cryptographique et préparation post-quantique\n")
    header.append(
        f"Cible : {clean(result.target)}  ({files_summary(result)}, {result.duration:.2f} s)", style="dim")
    console.print(Panel(header, box=box.ROUNDED))

    visible = [f for f in result.findings
               if show_all or f.severity not in {Severity.OK, Severity.INFO}]
    if not visible:
        console.print("Aucun actif cryptographique à afficher.")
    elif console.width >= 100:
        table = Table(box=box.SIMPLE_HEAVY, expand=True, show_lines=True)
        table.add_column("Gravité", no_wrap=True)
        table.add_column("Localisation", overflow="fold", ratio=3)
        table.add_column("Actif détecté", overflow="fold", ratio=2)
        table.add_column("Recommandation", overflow="fold", ratio=5)
        for finding in visible:
            style = STYLES[finding.severity]
            asset = Text(clean(finding.asset.display_name), style="bold")
            asset.append(f"\nusage : {finding.asset.usage}", style="dim")
            if result.runtime and proof(finding):
                asset.append(f"\n{proof(finding)}", style="cyan")
            where = Text(location(finding))
            status = status_text(result, finding)
            if status:
                where.append(f"\n{status}", style="bold" if status == "nouveau" else "dim")
            advice = Text(f"{finding.title}\n", style=style)
            advice.append(finding.recommendation)
            if finding.suppressed:
                advice.append(f"\nException : {clean(finding.suppression_reason or '')}", style="dim")
            severity = Text(f"{finding.severity.label}\n", style=style)
            severity.append(finding.rule_id, style="dim")
            if finding.priority in {"urgente", "haute"}:
                severity.append(f"\npriorité {finding.priority}", style="magenta")
            table.add_row(severity, where, asset, advice)
        console.print(table)
    else:  # terminal étroit : une fiche par alerte
        for finding in visible:
            status = status_text(result, finding)
            console.print(Text(
                f"{finding.severity.label} {finding.rule_id}  {location(finding)}"
                + (f"  [{status}]" if status else "")
                + (f"  ({proof(finding)})" if result.runtime and proof(finding) else ""),
                style=STYLES[finding.severity]))
            console.print(Text(f"  {clean(finding.asset.display_name)} — {finding.recommendation}"))

    console.print(Text("Hygiène actuelle   ").append_text(_bar(result.scores.hygiene)))
    console.print(Text("Préparation PQC    ").append_text(_bar(result.scores.pqc)))

    if result.runtime:
        r = result.runtime
        console.print(Text(
            f"Exécution : {r['confirmed']} actif(s) confirmé(s), {r['only_runtime']} apporté(s) par "
            f"l'exécution ({r['resolved']} inconnue(s) levée(s)), {r['line_executed']} sur une ligne exécutée, "
            f"{r['reached_by_generation']} atteint(s) avec des valeurs inventées, "
            f"{r['not_executed']} jamais exécuté(s), {r['untraced']} impossible(s) à suivre.",
            style="cyan"))
    if result.gate.passed:
        if result.verdict == "partial":
            console.print(Text(
                f"Statut CI : VALIDÉ AVEC RÉSERVES (code 0) — non vu : {' ; '.join(result.gaps)}",
                style="bold yellow"))
        else:
            console.print(Text("Statut CI : VALIDÉ (code 0) — aucune violation dans ce qui a été analysé",
                               style="bold green"))
        remaining = sum(1 for f in result.active if f.quantum.value == "vulnerable")
        if remaining:
            console.print(Text(
                f"Attention : {remaining} usage(s) restent vulnérables au quantique.", style="yellow"))
    else:
        console.print(Text(
            f"Statut CI : BLOQUÉ (code 1) — {' ; '.join(result.gate.reasons)}", style="bold red"))
    if result.coverage.dependencies:
        labels = {"analysed": "analysée", "partial": "partielle", "unsupported": "NON ANALYSÉE"}
        listing = sorted({(d.name, d.status) for d in result.coverage.dependencies})
        console.print(Text("Bibliothèques cryptographiques : "
                           + ", ".join(f"{clean(n)} ({labels[s]})" for n, s in listing), style="dim"))
    warnings = coverage_warnings(result)
    if warnings:
        console.print(Text("\nCouverture et limites :", style="bold"))
        for warning in warnings[:12]:
            console.print(Text(f"  • {warning}", style="dim"))
        if len(warnings) > 12:
            console.print(Text(f"  • … {len(warnings) - 12} autre(s), voir --json-out", style="dim"))
