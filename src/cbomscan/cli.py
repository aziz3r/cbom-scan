"""Interface en ligne de commande."""

from __future__ import annotations

import datetime as dt
import json
import os
import shlex
import sys
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console

from . import __version__
from . import baseline as baseline_module
from . import learned as learned_module
from .config import CONFIG_NAME, Config, ConfigError, load_config
from .reporters import cbom, html, markdown, sarif, terminal
from .reporters.common import result_dict
from .runtime import execute as runtime_execute
from .runtime import merge as runtime_merge
from .scanner import ScanError, scan

EXIT_OK, EXIT_BLOCKED, EXIT_ERROR = 0, 1, 2

app = typer.Typer(add_completion=False, pretty_exceptions_enable=False,
                  context_settings={"help_option_names": ["-h", "--help"]})


class Format(StrEnum):
    table = "table"
    json = "json"
    markdown = "markdown"


def _version(value: bool) -> None:
    if value:
        typer.echo(f"cbom-scan {__version__}")
        raise typer.Exit()


def _fail(message: str) -> NoReturn:
    Console(stderr=True, highlight=False).print(f"Erreur : {message}", markup=False)
    raise typer.Exit(EXIT_ERROR)


def _announce(message: str) -> None:
    Console(stderr=True, highlight=False).print(message, markup=False, style="dim")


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
    target: Annotated[Path | None, typer.Argument(help="Dossier ou fichier à analyser.")] = None,
    tls: Annotated[list[str] | None, typer.Option(
        "--tls", help="Serveur à inspecter (hôte:port). Répétable. Uniquement avec autorisation.")] = None,
    output_format: Annotated[Format, typer.Option("--format", help="Sortie standard.")] = Format.table,
    cbom_path: Annotated[Path, typer.Option("--cbom", help="Fichier CBOM à écrire.")] = Path("cbom.json"),
    no_cbom: Annotated[bool, typer.Option("--no-cbom", help="Ne pas écrire de CBOM.")] = False,
    sarif_path: Annotated[Path | None, typer.Option("--sarif", help="Écrire un rapport SARIF.")] = None,
    sarif_prefix: Annotated[str | None, typer.Option(
        "--sarif-prefix", help="Préfixe des chemins SARIF (déduit par défaut).")] = None,
    markdown_path: Annotated[Path | None, typer.Option(
        "--markdown", help="Écrire le commentaire de Pull Request.")] = None,
    html_path: Annotated[Path | None, typer.Option("--html", help="Écrire le rapport interactif.")] = None,
    json_path: Annotated[Path | None, typer.Option("--json-out", help="Écrire le rapport JSON détaillé.")] = None,
    baseline_path: Annotated[Path | None, typer.Option(
        "--baseline", help="Ne bloquer que les alertes absentes de cette baseline.")] = None,
    write_baseline: Annotated[Path | None, typer.Option(
        "--write-baseline", help="Enregistrer les alertes actuelles et sortir avec le code 0.")] = None,
    config_path: Annotated[Path | None, typer.Option(
        "--config", help=f"Configuration (défaut : {CONFIG_NAME} à la racine analysée).")] = None,
    no_config: Annotated[bool, typer.Option("--no-config", help="Ignorer tout fichier de configuration.")] = False,
    strict_pqc: Annotated[bool, typer.Option(
        "--strict-pqc", help="Bloquer aussi les usages vulnérables au quantique.")] = False,
    min_score: Annotated[int | None, typer.Option(
        "--min-score", min=0, max=100, help="Score d'hygiène minimal.")] = None,
    exclude: Annotated[list[str] | None, typer.Option("--exclude", help="Motif à exclure. Répétable.")] = None,
    runtime_path: Annotated[Path | None, typer.Option(
        "--runtime", help="Observations de « cbom-trace » à croiser avec l'analyse statique.")] = None,
    execute_command: Annotated[str | None, typer.Option(
        "--execute", help="Commande à exécuter (par défaut, les tests sont détectés).")] = None,
    static_only: Annotated[bool, typer.Option(
        "--static-only", help="Lire sans rien exécuter (code inconnu). Le verdict reste « avec réserves ».")] = False,
    sandbox: Annotated[str | None, typer.Option(
        "--sandbox", help="Image Docker à utiliser (par défaut, préparée à partir de vos dépendances).")] = None,
    no_sandbox: Annotated[bool, typer.Option(
        "--no-sandbox", help="Exécuter sur cette machine, avec vos droits. Code de confiance uniquement.")] = False,
    execute_timeout: Annotated[int, typer.Option(
        "--execute-timeout", min=1, help="Durée maximale de l'exécution, en secondes.")] = (
            runtime_execute.DEFAULT_TIMEOUT),
    no_explore: Annotated[bool, typer.Option(
        "--no-explore", help="Ne pas appeler les fonctions non testées avec des valeurs inventées.")] = False,
    explore_seconds: Annotated[int, typer.Option(
        "--explore-seconds", min=1, max=3600, help="Temps accordé à ces appels.")] = (
            runtime_execute.DEFAULT_EXPLORE_SECONDS),
    learned_path: Annotated[Path | None, typer.Option(
        "--learned", help=f"Base apprise (défaut : {learned_module.FILE_NAME} à la racine analysée).")] = None,
    no_learn: Annotated[bool, typer.Option(
        "--no-learn", help="Utiliser la base apprise sans l'enrichir.")] = False,
    jobs: Annotated[int | None, typer.Option(
        "--jobs", min=1, max=64, help="Processus d'analyse (automatique par défaut ; 1 : séquentiel).")] = None,
    fail_on_incomplete: Annotated[bool, typer.Option(
        "--fail-on-incomplete", help="Bloquer aussi quand une partie du projet n'a pas pu être analysée.")] = False,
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
    # Demandée explicitement, une exécution impossible est une erreur ; sinon, une réserve.
    explicit = execute_command is not None or sandbox is not None or no_sandbox
    # La variable ne change que le comportement par défaut (tests, postes sans Docker).
    static_only = static_only or (not explicit and os.environ.get("CBOM_STATIC_ONLY") == "1")
    if sandbox and no_sandbox:
        _fail("--sandbox et --no-sandbox sont incompatibles")
    if explicit and (static_only or runtime_path):
        _fail("--execute, --sandbox et --no-sandbox sont incompatibles avec --static-only et --runtime")
    if explicit and (target is None or not target.is_dir()):
        _fail("l'exécution exige un dossier de projet")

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
        events, problems, lines, image = None, [], None, None
        if runtime_path:
            events, lines = runtime_merge.load(runtime_path), runtime_merge.load_lines(runtime_path)
        elif static_only:
            problems = ["code lu seulement, rien n'a été exécuté"]
        elif target is not None and target.is_dir():
            try:
                observation = runtime_execute.execute(
                    target, execute_command, sandbox, execute_timeout, host=no_sandbox, announce=_announce)
                events, problems, lines = observation.events, observation.problems, observation.lines
                image = observation.image
            except runtime_execute.ExecutionError as error:
                if explicit:
                    raise
                problems = [f"exécution impossible : {error}"]
        elif target is not None:
            problems = ["un fichier seul n'est pas exécuté : indiquez le dossier du projet"]
        paired = [(a, e) for e in events or [] if (a := runtime_merge.to_asset(e)) is not None]
        observed = None if events is None else [a for a, _ in paired]
        if learned_path is None and target is not None and target.is_dir():
            learned_path = target / learned_module.FILE_NAME
        entries = learned_module.load(learned_path) if learned_path else []
        analyse = partial(
            scan, target, config=config, tls_targets=tls, baseline=known, strict_pqc=strict_pqc,
            min_score=min_score, fail_on_incomplete=fail_on_incomplete, runtime=observed, jobs=jobs,
            runtime_problems=problems, executed_lines=lines, learned=entries)
        result = analyse()
        unreached = [(f.asset.path, f.asset.line) for f in result.findings if "not-executed" in f.asset.flags]
        # Seulement dans le conteneur : appeler une fonction au hasard sur la machine serait dangereux.
        if unreached and image is not None and target is not None and not no_explore:
            _announce(f"Appel des fonctions non testées ({len(unreached)} ligne(s) visée(s))…")
            try:
                found = runtime_execute.explore(target, unreached, image, explore_seconds)
                result = analyse(
                    generated=[a for a in map(runtime_merge.to_asset, found.events) if a is not None],
                    generated_lines=found.lines)
            except runtime_execute.ExecutionError as error:
                _announce(f"Exploration impossible : {error}")
        # On n'apprend que des vrais tests, et seulement ce que la lecture n'avait pas trouvé.
        if not no_learn and learned_path is not None and target is not None and target.is_dir():
            unexplained = {(f.asset.path, f.asset.line, f.asset.algorithm) for f in result.findings
                           if f.asset.source == "runtime" and "generated" not in f.asset.flags}
            new = learned_module.learn(
                target, [(a, e) for a, e in paired if (a.path, a.line, a.algorithm) in unexplained],
                entries, dt.date.today())
            if new:
                learned_module.save(learned_path, entries + new)
                _announce(f"{len(new)} entrée(s) ajoutée(s) à {learned_path} (à vérifier).")
        cbom_text = None
        if not no_cbom or html_path:
            cbom_text = cbom.render(result)
    except (ConfigError, baseline_module.BaselineError, ScanError, cbom.CbomValidationError,
            runtime_merge.RuntimeError_, runtime_execute.ExecutionError, learned_module.LearnedError) as error:
        _fail(str(error))

    if not no_cbom and cbom_text is not None:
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
