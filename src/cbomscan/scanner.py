"""Orchestration : parcours du projet, analyse, jugement, décision."""

from __future__ import annotations

import datetime as dt
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from . import baseline as baseline_module
from . import dependencies, parallel
from . import learned as learned_module
from .analyzers import binary, cloud, generic, hardcoded, text_analyzer, tls
from .analyzers.containers import component_script, notebook_cells
from .analyzers.java_analyzer import JavaAnalyzer
from .analyzers.javascript_analyzer import JavaScriptAnalyzer
from .analyzers.pki import PKI_SUFFIXES, analyze_pki
from .analyzers.python_analyzer import PythonAnalyzer
from .analyzers.shell_analyzer import ShellAnalyzer
from .analyzers.sql_analyzer import SqlAnalyzer
from .config import Config
from .discovery import ALWAYS_SKIPPED, DEPENDENCY_DIRS, NOT_A_GAP, DiscoveryError, iter_files
from .models import Analysis, Asset, BlindSpot, Coverage, Finding
from .policy import evaluate
from .project import Project
from .runtime.merge import family, merge
from .scoring import Scores, compute

SKIPPED_DIRS = ALWAYS_SKIPPED | DEPENDENCY_DIRS  # pour les outils de mesure
COMPONENT_SUFFIXES = {".vue", ".svelte"}
SHEBANG_LANGUAGES = {b"python": "Python", b"python3": "Python", b"node": "JavaScript", b"sh": "Shell",
                     b"bash": "Shell", b"zsh": "Shell"}
SOURCE_LANGUAGES = {".py": "Python", ".pyw": "Python", ".js": "JavaScript", ".jsx": "JavaScript",
                    ".mjs": "JavaScript", ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
                    ".mts": "TypeScript", ".cts": "TypeScript", ".java": "Java", ".sh": "Shell", ".bash": "Shell",
                    ".zsh": "Shell", ".sql": "SQL"}
OTHER_LANGUAGES = {".kt": "Kotlin", ".go": "Go", ".rs": "Rust", ".c": "C/C++", ".cpp": "C/C++",
                   ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".scala": "Scala",
                   ".dart": "Dart", ".m": "Objective-C", ".h": "C/C++", ".hpp": "C/C++", ".cc": "C/C++",
                   ".cxx": "C/C++", ".mm": "Objective-C", ".kts": "Kotlin", ".groovy": "Groovy", ".pl": "Perl",
                   ".pm": "Perl", ".lua": "Lua", ".ex": "Elixir", ".exs": "Elixir", ".ps1": "PowerShell",
                   ".psm1": "PowerShell"}
TEXT_SEARCH_RULE = "GN001"  # la désactiver coupe la recherche textuelle
LEARNED_RULE = "GN003"  # la désactiver tait les entrées non confirmées de la base apprise
GENERATED_RULE = "GN002"  # la désactiver écarte les découvertes faites avec des valeurs inventées
MAX_FILE_BYTES = 5_000_000
MAX_TEXT_BYTES = 1_000_000  # recherche de secrets et de réglages dans les autres fichiers


class SourceAnalyzer(Protocol):
    def inspect(self, source: bytes, path: str, *, project: Project | None = None) -> Analysis: ...


class ScanError(RuntimeError):
    pass


@dataclass
class Gate:
    passed: bool
    reasons: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    findings: list[Finding]
    coverage: Coverage
    scores: Scores
    gate: Gate
    duration: float
    strict_pqc: bool = False
    min_score: int | None = None
    has_baseline: bool = False
    runtime: dict[str, int] = field(default_factory=dict)  # bilan statique / dynamique
    timestamp: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    @property
    def gaps(self) -> list[str]:
        """Ce que l'analyse n'a pas vu. Vide ne veut pas dire sûr, seulement « rien de connu »."""
        coverage = self.coverage
        found = []
        if coverage.blind_spots:
            found.append(f"{len(coverage.blind_spots)} zone(s) aveugle(s)")
        if coverage.parse_errors:
            found.append(f"{len(coverage.parse_errors)} fichier(s) analysé(s) partiellement")
        skipped = [s for s in coverage.skipped if NOT_A_GAP not in s]
        if skipped:
            found.append(f"{len(skipped)} élément(s) ignoré(s)")
        if coverage.unsupported:
            found.append(f"{sum(coverage.unsupported.values())} fichier(s) dans un langage non pris en charge")
        if coverage.network_errors:
            found.append("analyse réseau incomplète")
        if coverage.runtime_problems:
            found.append("exécution incomplète")
        if self.runtime.get("not_executed"):
            found.append(f"{self.runtime['not_executed']} usage(s) cryptographique(s) jamais exécuté(s)")
        if any("analyse de contexte limitée" in note for note in coverage.notes):
            found.append("contexte limité sur des fichiers très volumineux")
        return found

    @property
    def verdict(self) -> str:
        """blocked | partial | passed"""
        if not self.gate.passed:
            return "blocked"
        return "partial" if self.gaps else "passed"

    @property
    def violations(self) -> list[Finding]:
        return [f for f in self.active if f.blocking and f.status == "new"]

    def counts(self) -> Counter[str]:
        return Counter(f.severity.value for f in self.active)


def group_libraries(spots: list[BlindSpot]) -> list[BlindSpot]:
    """Une bibliothèque non analysée importée par 400 fichiers reste une seule zone aveugle."""
    files: Counter[str] = Counter(s.reason for s in spots if s.reason.startswith("bibliothèque"))
    grouped: list[BlindSpot] = []
    seen: set[str] = set()
    for spot in spots:
        if not spot.reason.startswith("bibliothèque"):
            grouped.append(spot)
        elif spot.reason not in seen:
            seen.add(spot.reason)
            count = files[spot.reason]
            suffix = f" ({count} fichiers)" if count > 1 else ""
            grouped.append(BlindSpot(spot.path, spot.line, spot.reason + suffix))
    return grouped


def shebang_language(path: Path) -> str | None:
    """Script sans extension : `#!/usr/bin/env python3`."""
    if path.suffix:
        return None
    try:
        with path.open("rb") as handle:
            first = handle.readline(200)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    words = first[2:].replace(b"/", b" ").split()
    return next((SHEBANG_LANGUAGES[w] for w in words if w in SHEBANG_LANGUAGES), None)


class UnreadableContainer(ValueError):
    pass


def _units(content: str, relative: str, language: str | None,
           container: str | None) -> tuple[list[tuple[str, str]], str]:
    """Découpe un fichier en morceaux de code : [(libellé, code)], langage."""
    if container == "notebook":
        cells = notebook_cells(content)
        if cells is None:
            raise UnreadableContainer(relative)
        return [(f"cellule {number}", code) for number, code in cells], "Python"
    if container == "composant":
        code, typescript = component_script(content)
        return [("", code)], "TypeScript" if typescript else "JavaScript"
    return [("", content)], language or "Python"


def _read_manifest(path: Path, relative: str, coverage: Coverage) -> None:
    try:
        content = path.read_text(encoding="utf-8", errors="replace") if path.stat().st_size <= MAX_FILE_BYTES else ""
    except OSError as error:
        raise ScanError(f"fichier illisible : {relative} ({error.strerror})") from error
    found = dependencies.parse(relative, content) if content else []
    if found is None:
        coverage.notes.append(f"{relative} : fichier de dépendances illisible")
        return
    coverage.dependencies += found


def _unsupported_dependencies(coverage: Coverage) -> list[BlindSpot]:
    """Une bibliothèque déclarée mais non comprise est une zone aveugle, même sans import vu."""
    reported = " ".join(spot.reason.lower() for spot in coverage.blind_spots)
    spots = []
    for item in sorted(coverage.dependencies, key=lambda d: (d.name, d.path)):
        short = item.name.rsplit(":", 1)[-1].lower()
        if item.status != dependencies.UNSUPPORTED or short in reported or short.removeprefix("py") in reported:
            continue
        reported += f" {short}"
        spots.append(BlindSpot(item.path, 1, f"dépendance cryptographique non analysée : {item.name}"))
    return spots


def _judge(assets: list[Asset], content: str, config: Config, strict_pqc: bool, today: dt.date,
           coverage: Coverage) -> list[Finding]:
    findings = [evaluate(a, config, strict_pqc) for a in assets]
    if findings:
        coverage.notes += baseline_module.apply_suppressions(findings, content.split("\n"), today)
    return findings


def scan(
    target: Path | None,
    config: Config | None = None,
    tls_targets: list[str] | None = None,
    baseline: Counter[str] | None = None,
    strict_pqc: bool = False,
    min_score: int | None = None,
    today: dt.date | None = None,
    fail_on_incomplete: bool = False,
    runtime: list[Asset] | None = None,
    jobs: int | None = None,
    runtime_problems: list[str] | None = None,
    executed_lines: dict[str, set[int]] | None = None,
    generated: list[Asset] | None = None,
    generated_lines: dict[str, set[int]] | None = None,
    learned: list[learned_module.Entry] | None = None,
) -> ScanResult:
    started = time.perf_counter()
    config = config or Config()
    strict_pqc = strict_pqc or config.strict_pqc
    min_score = min_score if min_score is not None else config.min_score
    today = today or dt.date.today()
    coverage = Coverage(text_search=TEXT_SEARCH_RULE not in config.disabled_rules)
    findings: list[Finding] = []
    recalled: list[Asset] = []  # tiré de la base apprise
    python = PythonAnalyzer()
    javascript = JavaScriptAnalyzer()
    analyzers: dict[str, SourceAnalyzer] = {
        "Python": python, "JavaScript": javascript, "TypeScript": javascript, "Java": JavaAnalyzer(),
        "Shell": ShellAnalyzer(), "SQL": SqlAnalyzer()}

    if target is not None:
        if not target.exists():
            raise ScanError(f"chemin introuvable : {target}")
        limit = config.max_file_mb * 1_000_000 if config.max_file_mb else MAX_FILE_BYTES
        try:
            found = list(iter_files(target, config.exclude, coverage))
        except DiscoveryError as error:
            raise ScanError(str(error)) from error
        files = {relative: path for path, relative in found}
        project = Project(files, limit)
        tasks = [(relative, SOURCE_LANGUAGES[path.suffix.lower()]) for path, relative in found
                 if path.suffix.lower() in SOURCE_LANGUAGES and path.stat().st_size <= limit]
        prepared = parallel.analyse(tasks, files, limit, jobs if jobs is not None else parallel.default_jobs())
        for path, relative in found:
            coverage.files_seen += 1
            suffix = path.suffix.lower()
            if dependencies.is_manifest(path.name):
                _read_manifest(path, relative, coverage)
            language = SOURCE_LANGUAGES.get(suffix) or shebang_language(path)
            if path.name == "Dockerfile" or suffix == ".dockerfile":
                language = "Shell"
            container = "notebook" if suffix == ".ipynb" else "composant" if suffix in COMPONENT_SUFFIXES else None
            if suffix in OTHER_LANGUAGES:
                other = OTHER_LANGUAGES[suffix]
                coverage.unsupported[other] = coverage.unsupported.get(other, 0) + 1
            try:
                size = path.stat().st_size
                is_config = suffix in text_analyzer.CONFIG_SUFFIXES or path.name.lower() in text_analyzer.CONFIG_NAMES
                if language is None and container is None and suffix not in PKI_SUFFIXES:
                    with path.open("rb") as handle:
                        compiled = binary.is_binary(handle.read(4))
                    if compiled:
                        coverage.unsupported["programme compilé"] = coverage.unsupported.get("programme compilé", 0) + 1
                        if size <= binary.MAX_BYTES:
                            found_inside = binary.find(path.read_bytes(), relative)
                            findings += [evaluate(a, config, strict_pqc) for a in found_inside]
                        else:
                            coverage.skipped.append(f"{relative} (programme compilé trop volumineux)")
                        continue
                    # Autres fichiers : clés privées écrites en clair et réglages TLS.
                    if size <= MAX_TEXT_BYTES:
                        data = path.read_bytes()
                        if b"\0" not in data[:4096]:
                            content = data.decode("utf-8", "replace")
                            extra = text_analyzer.embedded_keys(content, relative)
                            if is_config:
                                extra += text_analyzer.configuration(content, relative)
                            if suffix in OTHER_LANGUAGES and coverage.text_search:
                                extra += generic.inspect(content, relative, OTHER_LANGUAGES[suffix])
                            findings += _judge(extra, content, config, strict_pqc, today, coverage)
                    elif is_config:
                        coverage.skipped.append(f"{relative} (configuration trop volumineuse)")
                    elif suffix in OTHER_LANGUAGES:
                        coverage.skipped.append(f"{relative} (trop volumineux pour la recherche textuelle)")
                    continue
                if size > limit:
                    coverage.skipped.append(f"{relative} (plus de {limit // 1_000_000} Mo)")
                    continue
                data = path.read_bytes()
            except OSError as error:
                raise ScanError(f"fichier illisible : {relative} ({error.strerror})") from error

            if suffix in PKI_SUFFIXES:
                coverage.pki_files += 1
                assets, notes = analyze_pki(data, relative, suffix)
                coverage.notes += notes
                findings += [evaluate(a, config, strict_pqc) for a in assets]
                continue

            content = data.decode("utf-8", "replace")
            try:
                units, language = _units(content, relative, language, container)
                analysis = Analysis([], False)
                for label, code in units:
                    ready = prepared.pop(relative, None) if container is None else None
                    if isinstance(ready, str):
                        raise RuntimeError(ready)
                    part = ready or analyzers[language].inspect(code.encode(), relative, project=project)
                    for asset in part.assets:
                        if label:
                            asset.symbol = f"{label} : {asset.symbol}"
                            asset.context = f"{label}:{asset.context}"
                    analysis.assets += part.assets
                    analysis.blind_spots += part.blind_spots
                    analysis.has_error = analysis.has_error or part.has_error
            except UnreadableContainer:
                coverage.parse_errors.append(relative)
                continue
            except Exception as error:  # échec fermé : on ne valide pas ce qu'on n'a pas lu
                raise ScanError(f"échec d'analyse de {relative} : {type(error).__name__}: {error}") from error
            coverage.languages[language] = coverage.languages.get(language, 0) + 1
            if language == "Python":
                coverage.python_files += 1
            if analysis.has_error:
                coverage.parse_errors.append(relative)
            coverage.blind_spots += analysis.blind_spots
            if any("context-limited" in a.flags for a in analysis.assets):
                coverage.notes.append(
                    f"{relative} : analyse de contexte limitée (fichier très volumineux ou imbriqué)")
            assets = analysis.assets + text_analyzer.embedded_keys(content, relative)
            if language == "Shell" and (is_config or path.name == "Dockerfile"):
                assets += text_analyzer.configuration(content, relative)
            if language == "Python" and container is None:
                assets += hardcoded.find(content, relative) + cloud.find(content, relative)
            if learned and language == "Python" and container is None:
                doubted = {a.line for a in analysis.assets if a.algorithm == "unknown"}
                recalled += learned_module.find(content, relative, learned, doubted)
            source_lines = content if container != "notebook" else ""
            findings += _judge(assets, source_lines, config, strict_pqc, today, coverage)

    coverage.blind_spots = group_libraries(coverage.blind_spots)
    coverage.blind_spots += _unsupported_dependencies(coverage)

    coverage.runtime_problems += runtime_problems or []
    summary: dict[str, int] = {}
    if runtime is not None:
        if GENERATED_RULE in config.disabled_rules:
            generated = None
        only_runtime, summary = merge([f.asset for f in findings], runtime, executed_lines,
                                      generated, generated_lines)
        # Une alerte « inconnu » que l'exécution a identifiée est remplacée par le fait observé.
        # Une alerte bloquante n'est jamais effacée : le journal vient du programme observé.
        findings = [f for f in findings if f.blocking or "resolved-at-runtime" not in f.asset.flags]
        findings += [evaluate(a, config, strict_pqc) for a in only_runtime]

    # La base ne fait qu'ajouter : rien de ce qui précède n'est modifié, et un fait déjà établi
    # au même endroit n'est pas répété.
    established = {(f.asset.path, f.asset.line, family(f.asset.algorithm)) for f in findings}
    for asset in recalled:
        place = (asset.path, asset.line, family(asset.algorithm))
        if place in established or ("learned" in asset.flags and LEARNED_RULE in config.disabled_rules):
            continue
        established.add(place)
        findings.append(evaluate(asset, config, strict_pqc))

    for endpoint in tls_targets or []:
        assets, notes, errors = tls.inspect(endpoint)
        coverage.notes += notes
        coverage.network_errors += errors
        findings += [evaluate(a, config, strict_pqc) for a in assets]

    findings.sort(key=lambda f: (f.severity.rank, f.asset.path, f.asset.line, f.asset.algorithm))
    for finding in findings:
        finding.fingerprint = baseline_module.fingerprint(finding)
    if baseline is not None:
        baseline_module.apply(findings, baseline)

    scores = compute(findings)
    result = ScanResult(
        target=str(target) if target is not None else ", ".join(tls_targets or []),
        findings=findings, coverage=coverage, scores=scores, gate=Gate(True),
        duration=0.0, strict_pqc=strict_pqc, min_score=min_score,
        has_baseline=baseline is not None, runtime=summary,
    )
    reasons = []
    if result.violations:
        count = len(result.violations)
        label = "nouvelle(s) violation(s) bloquante(s)" if baseline is not None else "violation(s) bloquante(s)"
        reasons.append(f"{count} {label}")
    if min_score is not None and scores.hygiene is not None and scores.hygiene < min_score:
        reasons.append(f"hygiène {scores.hygiene}/100 sous le seuil de {min_score}")
    if (fail_on_incomplete or config.fail_on_incomplete) and result.gaps:
        reasons.append(f"analyse incomplète : {', '.join(result.gaps)}")
    result.gate = Gate(passed=not reasons, reasons=reasons)
    result.duration = time.perf_counter() - started
    return result
