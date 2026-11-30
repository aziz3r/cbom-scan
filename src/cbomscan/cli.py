"""Interface en ligne de commande."""

from __future__ import annotations

import json
import shlex
import sys
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from . import __version__
from . import baseline as baseline_module
from .config import CONFIG_NAME, Config, ConfigError, load_config
from .reporters import cbom, html, markdown, sarif, terminal
from .reporters.common import result_dict
from .scanner import ScanError, scan

EXIT_OK, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2

app = typer.Typer(add_completion=False, pretty_exceptions_enable=False,
                  context_settings={"help_option_names": ["-h", "--help"]})


class Format(str, Enum):
    table = "table"
    json = "json"
    markdown = "markdown"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"cbom-scan {__version__}")
        raise typer.Exit()


def _fail(message: str) -> None:
    Console(stderr=True, highlight=False).print(f"Erreur : {message}", markup=False)
    raise typer.Exit(EXIT_ERROR)


def _write(path: Path, content: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as error:
        _fail(f"écriture impossible de {path} : {error.strerror}")


def _repository_prefix(target: Path) -> str:
    """Chemin du dossier analysé relativement au répertoire courant (pour SARIF)."""
    try:
        relative = target.resolve().relative_to(Path.cwd().resolve())
    except ValueError:
        return ""
    if target.is_file():
        relative = relative.parent
    return "" if relative == Path(".") else relative.as_posix()


@app.command()
def run(
    target: Annotated[Optional[Path], typer.Argument(help="Dossier ou fichier à analyser.")] = None,
    tls: Annotated[Optional[list[str]], typer.Option(
        "--tls", help="Serveur à inspecter (hôte:port). Répétable. Uniquement avec autorisation.")] = None,
    output_format: Annotated[Format, typer.Option("--format", help="Sortie standard.")] = Format.table,
    cbom_path: Annotated[Path, typer.Option("--cbom", help="Fichier CBOM à écrire.")] = Path("cbom.json"),
    no_cbom: Annotated[bool, typer.Option("--no-cbom", help="Ne pas écrire de CBOM.")] = False,
    sarif_path: Annotated[Optional[Path], typer.Option("--sarif", help="Écrire un rapport SARIF.")] = None,
    sarif_prefix: Annotated[Optional[str], typer.Option(
        "--sarif-prefix", help="Préfixe des chemins SARIF (déduit par défaut).")] = None,
    markdown_path: Annotated[Optional[Path], typer.Option(
        "--markdown", help="Écrire le commentaire de Pull Request.")] = None,
    html_path: Annotated[Optional[Path], typer.Option("--html", help="Écrire le rapport interactif.")] = None,
    json_path: Annotated[Optional[Path], typer.Option("--json-out", help="Écrire le rapport JSON détaillé.")] = None,
    baseline_path: Annotated[Optional[Path], typer.Option(
        "--baseline", help="Ne bloquer que les alertes absentes de cette baseline.")] = None,
    write_baseline: Annotated[Optional[Path], typer.Option(
        "--write-baseline", help="Enregistrer les alertes actuelles et sortir avec le code 0.")] = None,
    config_path: Annotated[Optional[Path], typer.Option(
        "--config", help=f"Configuration (défaut : {CONFIG_NAME} à la racine analysée).")] = None,
    no_config: Annotated[bool, typer.Option("--no-config", help="Ignorer tout fichier de configuration.")] = False,
    strict_pqc: Annotated[bool, typer.Option(
        "--strict-pqc", help="Bloquer aussi les usages vulnérables au quantique.")] = False,
    min_score: Annotated[Optional[int], typer.Option(
        "--min-score", min=0, max=100, help="Score d'hygiène minimal.")] = None,
    exclude: Annotated[Optional[list[str]], typer.Option("--exclude", help="Motif à exclure. Répétable.")] = None,
    quiet_ok: Annotated[bool, typer.Option("--hide-ok", help="Masquer les actifs conformes au terminal.")] = False,
    web: Annotated[bool, typer.Option(
        "--serve", help="Ouvrir l'interface web locale. Le chemin indiqué est le seul dossier consultable.")] = False,
    port: Annotated[int, typer.Option("--port", min=0, max=65535, help="Port de l'interface locale.")] = 8765,
    version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True)] = False,
) -> None:
    """Inventorie la cryptographie d'un projet, produit un CBOM et applique la politique.

    Codes de sortie : 0 validé, 1 bloqué par la politique, 2 analyse impossible.
    """
    if web:
        if target is None or not target.is_dir():
            _fail("--serve exige un dossier existant, par exemple : cbom-scan --serve ~/Desktop")
        from .server import serve

        try:
            serve(target, port)
        except OSError as error:
            _fail(f"port {port} indisponible : {error.strerror}")
        return

    if target is None and not tls:
        _fail("indiquer un chemin à analyser ou au moins une cible --tls")
    if no_config and config_path:
        _fail("--config et --no-config sont incompatibles")
    if target is not None and not target.exists():
        _fail(f"chemin introuvable : {target}")

    try:
        if no_config:
            config = Config()
        else:
            if config_path is None and target is not None and target.is_dir():
                candidate = target / CONFIG_NAME
                config_path = candidate if candidate.is_file() else None
            config = load_config(config_path)
        config.exclude += exclude or []
        known = baseline_module.load(baseline_path) if baseline_path else None
        result = scan(target, config=config, tls_targets=tls, baseline=known,
                      strict_pqc=strict_pqc, min_score=min_score)
        cbom_text = None
        if not no_cbom or html_path:
            cbom_text = cbom.render(result)
    except (ConfigError, baseline_module.BaselineError, ScanError, cbom.CbomValidationError) as error:
        _fail(str(error))
        return

    if not no_cbom:
        _write(cbom_path, cbom_text)
    if sarif_path:
        prefix = sarif_prefix
        if prefix is None:
            prefix = _repository_prefix(target) if target is not None else ""
        _write(sarif_path, sarif.render(result, prefix))
    if markdown_path:
        _write(markdown_path, markdown.render(result))
    if json_path:
        _write(json_path, json.dumps(result_dict(result), indent=2, ensure_ascii=False) + "\n")
    if html_path:
        command = shlex.join(["cbom-scan", *sys.argv[1:]])
        _write(html_path, html.render([html.scenario("Analyse", result, command, cbom_text)]))

    if output_format == Format.json:
        sys.stdout.write(json.dumps(result_dict(result), indent=2, ensure_ascii=False) + "\n")
    elif output_format == Format.markdown:
        sys.stdout.write(markdown.render(result))
    else:
        console = Console(highlight=False)
        if config.source:
            console.print(f"Configuration : {config.source}", style="dim", markup=False)
        terminal.render(result, console, show_all=not quiet_ok)
        if not no_cbom:
            console.print(f"CBOM CycloneDX 1.6 (validé) : {cbom_path}", markup=False)

    # Un serveur demandé mais non analysé ne doit pas passer pour conforme.
    incomplete = bool(result.coverage.network_errors)

    if write_baseline:
        if incomplete:
            _fail("baseline non écrite : l'analyse réseau est incomplète")
        baseline_module.save(result.findings, write_baseline)
        Console(stderr=True).print(f"Baseline enregistrée : {write_baseline}", markup=False)
        raise typer.Exit(EXIT_OK)
    if not result.gate.passed:
        raise typer.Exit(EXIT_BLOCKED)
    if incomplete:
        Console(stderr=True).print("Erreur : analyse réseau incomplète.", markup=False)
        raise typer.Exit(EXIT_ERROR)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
