"""Orchestration : parcours du projet, analyse, jugement, décision."""

from __future__ import annotations

import datetime as dt
import os
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from . import baseline as baseline_module
from .analyzers import tls
from .analyzers.pki import PKI_SUFFIXES, analyze_pki
from .analyzers.python_analyzer import PythonAnalyzer
from .config import Config
from .models import Coverage, Finding
from .policy import evaluate
from .scoring import Scores, compute

SKIPPED_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
                ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "site-packages",
                "build", "dist", ".eggs"}
OTHER_LANGUAGES = {".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
                   ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java",
                   ".kt": "Kotlin", ".go": "Go", ".rs": "Rust", ".c": "C/C++",
                   ".cpp": "C/C++", ".cs": "C#", ".rb": "Ruby", ".php": "PHP"}
MAX_FILE_BYTES = 2_000_000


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
    timestamp: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.UTC))

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    @property
    def violations(self) -> list[Finding]:
        return [f for f in self.active if f.blocking and f.status == "new"]

    def counts(self) -> Counter[str]:
        return Counter(f.severity.value for f in self.active)


def _excluded(relative: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        trimmed = pattern.rstrip("/")
        if fnmatch(relative, pattern) or relative == trimmed or relative.startswith(trimmed + "/"):
            return True
    return False


def iter_files(root: Path, exclude: list[str], coverage: Coverage) -> Iterator[tuple[Path, str]]:
    """Fichiers réguliers sous `root`. Les liens symboliques ne sont pas suivis."""
    if root.is_file():
        yield root, root.name
        return

    def on_error(error: OSError) -> None:
        raise ScanError(f"dossier illisible : {error.filename} ({error.strerror})")

    for directory, names, files in os.walk(root, followlinks=False, onerror=on_error):
        base = Path(directory)
        kept = []
        for name in sorted(names):
            relative = (base / name).relative_to(root).as_posix()
            if name in SKIPPED_DIRS or _excluded(relative, exclude):
                if name not in {".git", "__pycache__"}:
                    coverage.skipped.append(f"{relative}/ (dossier exclu)")
            elif (base / name).is_symlink():
                coverage.skipped.append(f"{relative} (lien symbolique)")
            else:
                kept.append(name)
        names[:] = kept
        for name in sorted(files):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if _excluded(relative, exclude):
                coverage.skipped.append(f"{relative} (exclu par configuration)")
            elif path.is_symlink():
                coverage.skipped.append(f"{relative} (lien symbolique)")
            elif path.is_file():
                yield path, relative


def scan(
    target: Path | None,
    config: Config | None = None,
    tls_targets: list[str] | None = None,
    baseline: Counter[str] | None = None,
    strict_pqc: bool = False,
    min_score: int | None = None,
    today: dt.date | None = None,
) -> ScanResult:
    started = time.perf_counter()
    config = config or Config()
    strict_pqc = strict_pqc or config.strict_pqc
    min_score = min_score if min_score is not None else config.min_score
    today = today or dt.date.today()
    coverage = Coverage()
    findings: list[Finding] = []
    analyzer = PythonAnalyzer()

    if target is not None:
        if not target.exists():
            raise ScanError(f"chemin introuvable : {target}")
        for path, relative in iter_files(target, config.exclude, coverage):
            coverage.files_seen += 1
            suffix = path.suffix.lower()
            is_python = suffix in {".py", ".pyw"}
            if not is_python and suffix not in PKI_SUFFIXES:
                if suffix in OTHER_LANGUAGES:
                    language = OTHER_LANGUAGES[suffix]
                    coverage.unsupported[language] = coverage.unsupported.get(language, 0) + 1
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    coverage.skipped.append(f"{relative} (plus de {MAX_FILE_BYTES // 1_000_000} Mo)")
                    continue
                data = path.read_bytes()
            except OSError as error:
                raise ScanError(f"fichier illisible : {relative} ({error.strerror})") from error
            if is_python:
                coverage.python_files += 1
                try:
                    assets, has_error = analyzer.analyze(data, relative)
                except Exception as error:  # échec fermé : on ne valide pas ce qu'on n'a pas lu
                    raise ScanError(f"échec d'analyse de {relative} : {type(error).__name__}: {error}") from error
                if has_error:
                    coverage.parse_errors.append(relative)
                if any("context-limited" in a.flags for a in assets):
                    coverage.notes.append(
                        f"{relative} : analyse de contexte limitée (fichier très volumineux ou imbriqué)")
                file_findings = [evaluate(a, config, strict_pqc) for a in assets]
                coverage.notes += baseline_module.apply_suppressions(
                    file_findings, data.decode("utf-8", "replace").split("\n"), today)
                findings += file_findings
            else:
                coverage.pki_files += 1
                assets, notes = analyze_pki(data, relative, suffix)
                coverage.notes += notes
                findings += [evaluate(a, config, strict_pqc) for a in assets]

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
        has_baseline=baseline is not None,
    )
    reasons = []
    if result.violations:
        count = len(result.violations)
        label = "nouvelle(s) violation(s) bloquante(s)" if baseline is not None else "violation(s) bloquante(s)"
        reasons.append(f"{count} {label}")
    if min_score is not None and scores.hygiene is not None and scores.hygiene < min_score:
        reasons.append(f"hygiène {scores.hygiene}/100 sous le seuil de {min_score}")
    result.gate = Gate(passed=not reasons, reasons=reasons)
    result.duration = time.perf_counter() - started
    return result
