"""Quels fichiers lire : rien n'est sauté sur son seul nom.

Un dossier `build/` peut contenir du code source. La décision s'appuie donc sur ce
que Git connaît :

- dossiers de dépendances (`node_modules`, environnements virtuels) : sautés, sauf
  s'ils contiennent des fichiers **suivis par Git** (code vendu avec le projet) ;
- `build/`, `dist/`… : lus, sauf si Git les **ignore** entièrement (sortie générée).

Tout ce qui est sauté est listé. Les liens symboliques ne sont jamais suivis : un
lien dont la cible est déjà analysée n'est pas un manque, les autres le sont.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterator
from fnmatch import fnmatch
from pathlib import Path

from .models import Coverage

# Jamais du code du projet : métadonnées et caches.
ALWAYS_SKIPPED = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
DEPENDENCY_DIRS = {"node_modules", "site-packages", ".venv", "venv", ".tox", ".eggs", "bower_components"}
GENERATED_DIRS = {"build", "dist", "out", "target", ".next", ".nuxt", "coverage"}

# Cette mention exclut une entrée des « manques » du verdict.
NOT_A_GAP = "(dépendances ou fichiers générés)"


class DiscoveryError(RuntimeError):
    pass


def _excluded(relative: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        trimmed = pattern.rstrip("/")
        if fnmatch(relative, pattern) or relative == trimmed or relative.startswith(trimmed + "/"):
            return True
    return False


class GitView:
    """Ce que Git sait du dossier analysé. Vide hors d'un dépôt."""

    def __init__(self, root: Path):
        self.available = False
        self.tracked_dirs: set[str] = set()
        self.visible_dirs: set[str] = set()  # suivis, ou non suivis mais non ignorés
        tracked = self._list(root, "--cached")
        if tracked is None:
            return
        others = self._list(root, "--others", "--exclude-standard") or []
        self.available = True
        for target, files in ((self.tracked_dirs, tracked), (self.visible_dirs, tracked + others)):
            for name in files:
                parts = name.split("/")[:-1]
                for index in range(len(parts)):
                    target.add("/".join(parts[: index + 1]))

    @staticmethod
    def _list(root: Path, *options: str) -> list[str] | None:
        binary = shutil.which("git")
        if binary is None:
            return None
        # fsmonitor et hooks neutralisés : le dossier analysé peut être hostile.
        command = [binary, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}",
                   "-C", str(root), "ls-files", "-z", *options]
        try:
            done = subprocess.run(command, capture_output=True, timeout=60)  # noqa: S603
        except (OSError, subprocess.TimeoutExpired):
            return None
        if done.returncode != 0:
            return None
        return [name for name in done.stdout.decode("utf-8", "replace").split("\0") if name]


def _is_virtualenv(directory: Path) -> bool:
    try:
        return (directory / "pyvenv.cfg").is_file()
    except OSError:  # dossier illisible : le parcours le signalera
        return False


def _skip_reason(name: str, directory: Path, relative: str, git: GitView) -> str | None:
    if name in DEPENDENCY_DIRS or _is_virtualenv(directory):
        return None if relative in git.tracked_dirs else NOT_A_GAP
    if name in GENERATED_DIRS and git.available and relative not in git.visible_dirs:
        return NOT_A_GAP
    return None


def iter_files(root: Path, exclude: list[str], coverage: Coverage) -> Iterator[tuple[Path, str]]:
    """Fichiers réguliers sous `root`, avec leur chemin relatif."""
    if root.is_file():
        yield root, root.name
        return

    def on_error(error: OSError) -> None:
        raise DiscoveryError(f"dossier illisible : {error.filename} ({error.strerror})")

    git = GitView(root)
    real_root = root.resolve()
    yielded: set[Path] = set()
    links: list[tuple[Path, str]] = []

    for current, names, files in os.walk(root, followlinks=False, onerror=on_error):
        base = Path(current)
        kept = []
        for name in sorted(names):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if name in ALWAYS_SKIPPED:
                continue
            if path.is_symlink():
                links.append((path, relative))
            elif _excluded(relative, exclude):
                coverage.skipped.append(f"{relative}/ (exclu par configuration)")
            elif reason := _skip_reason(name, path, relative, git):
                coverage.skipped.append(f"{relative}/ {reason}")
            else:
                kept.append(name)
        names[:] = kept
        for name in sorted(files):
            path = base / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                links.append((path, relative))
            elif _excluded(relative, exclude):
                coverage.skipped.append(f"{relative} (exclu par configuration)")
            elif path.is_file():
                yielded.add(path.resolve())
                yield path, relative

    for path, relative in links:
        try:
            target = path.resolve(strict=True)
        except (OSError, RuntimeError):
            coverage.skipped.append(f"{relative} (lien symbolique cassé)")
            continue
        covered = target in yielded or (target.is_dir() and any(target in f.parents for f in yielded))
        if covered and real_root in target.parents:
            coverage.skipped.append(f"{relative} (lien interne vers un contenu analysé) {NOT_A_GAP}")
        else:
            coverage.skipped.append(f"{relative} (lien symbolique non suivi)")
