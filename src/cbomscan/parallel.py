"""Analyse des fichiers sources sur plusieurs processus, pour les grands projets.

Les résultats sont identiques à l'analyse séquentielle : seul l'ordre de calcul
change. Si les processus ne peuvent pas être lancés, on revient au séquentiel.
"""

from __future__ import annotations

import multiprocessing
import os
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path

from .analyzers.java_analyzer import JavaAnalyzer
from .analyzers.javascript_analyzer import JavaScriptAnalyzer
from .analyzers.python_analyzer import PythonAnalyzer
from .analyzers.shell_analyzer import ShellAnalyzer
from .analyzers.sql_analyzer import SqlAnalyzer
from .models import Analysis
from .project import Project

THRESHOLD = 300  # en dessous, lancer des processus coûte plus que cela ne rapporte
MAX_WORKERS = 8

_project: Project | None = None


def default_jobs() -> int:
    configured = os.environ.get("CBOM_JOBS", "")
    if configured.isdigit():
        return max(1, int(configured))
    return min(MAX_WORKERS, os.cpu_count() or 1)


def _start(files: dict[str, Path], max_bytes: int) -> None:
    global _project
    _project = Project(files, max_bytes)


def _analyse(task: tuple[str, str]) -> tuple[str, Analysis | str]:
    relative, language = task
    if _project is None:
        return relative, "processus non initialisé"
    data = _project.read(relative)
    if data is None:
        return relative, "fichier illisible"
    analyzers: dict[str, type[PythonAnalyzer | JavaAnalyzer | JavaScriptAnalyzer | ShellAnalyzer | SqlAnalyzer]] = {
        "Python": PythonAnalyzer, "Java": JavaAnalyzer, "Shell": ShellAnalyzer, "SQL": SqlAnalyzer}
    analyzer = analyzers.get(language, JavaScriptAnalyzer)()
    try:
        return relative, analyzer.inspect(data, relative, project=_project)
    except Exception as error:  # transmis au processus principal, qui échoue
        return relative, f"{type(error).__name__}: {error}"


def analyse(tasks: list[tuple[str, str]], files: dict[str, Path], max_bytes: int,
            jobs: int) -> dict[str, Analysis | str]:
    """{chemin: analyse ou message d'erreur}. Vide si le parallélisme n'est pas utilisé."""
    if jobs <= 1 or len(tasks) < THRESHOLD:
        return {}
    try:
        with ProcessPoolExecutor(max_workers=jobs, mp_context=multiprocessing.get_context("spawn"),
                                 initializer=_start, initargs=(files, max_bytes)) as pool:
            return dict(pool.map(_analyse, tasks, chunksize=16))
    except (BrokenProcessPool, OSError, RuntimeError):
        return {}
