"""Trouver la commande de test et préparer l'image Docker qui l'exécutera.

La préparation **a accès au réseau** et lance le code d'installation des
dépendances. L'exécution des tests, elle, se fait ensuite sans réseau.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shlex
import tarfile
import tomllib
from pathlib import Path
from typing import Any

BASE_IMAGE = "python:3.12-slim"
PYTEST = "python3 -m pytest -q -p no:cacheprovider"
SKIPPED = {".git", "node_modules", "site-packages", "__pycache__", ".venv", "venv", ".tox"}
TEST_EXTRAS = ("test", "tests", "dev")
MAX_SEARCHED = 20_000


def _has_python_tests(target: Path) -> bool:
    seen = 0
    for _, directories, files in os.walk(target):
        directories[:] = sorted(d for d in directories if d not in SKIPPED)
        for name in files:
            if name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py") or name == "tests.py"):
                return True
        seen += len(files)
        if seen > MAX_SEARCHED:
            break
    return False


def _npm_test(target: Path) -> bool:
    try:
        script = json.loads((target / "package.json").read_text(encoding="utf-8"))["scripts"]["test"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return isinstance(script, str) and "no test specified" not in script


def detect_command(target: Path) -> str | None:
    if _has_python_tests(target):
        return PYTEST
    return "npm test" if _npm_test(target) else None


def dependency_files(target: Path) -> list[Path]:
    names = ["pyproject.toml", "setup.py", "setup.cfg", *sorted(p.name for p in target.glob("requirements*.txt"))]
    return [target / name for name in names if (target / name).is_file() and not (target / name).is_symlink()]


def _requirements(groups: dict[str, Any], name: str, seen: set[str]) -> list[str]:
    """Contenu d'un groupe PEP 735, inclusions comprises (le pip de l'image ne connaît pas --group)."""
    if name in seen:
        return []
    seen.add(name)
    found: list[str] = []
    for item in groups.get(name, []):
        if isinstance(item, dict):
            found += _requirements(groups, str(item.get("include-group", "")), seen)
        # Ni option de pip, ni saut de ligne qui ajouterait une instruction au Dockerfile.
        elif isinstance(item, str) and not item.startswith("-") and item.isprintable():
            found.append(item)
    return found


def _declared(target: Path) -> tuple[list[str], list[str]]:
    """(extras du projet, dépendances du premier groupe de test)."""
    try:
        data = tomllib.loads((target / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], []
    # Tous les extras (des fonctions que les tests exercent), sauf la documentation.
    extras = [n for n in data.get("project", {}).get("optional-dependencies", {})
              if n not in {"doc", "docs"} and re.fullmatch(r"[\w.-]+", n)]
    groups = data.get("dependency-groups", {})
    chosen = next((n for n in TEST_EXTRAS if n in groups), None)
    return sorted(extras), _requirements(groups, chosen, set()) if chosen else []


def dockerfile(target: Path) -> str:
    steps = ["pip install --no-cache-dir pytest"]
    names = [p.name for p in dependency_files(target)]
    for name in names:
        if name.startswith("requirements") and re.fullmatch(r"[\w.-]+", name):
            steps.append(f"pip install --no-cache-dir -r {name}")
    extras, grouped = _declared(target)
    if {"pyproject.toml", "setup.py"} & set(names):
        # Le projet installé sert à ses dépendances : à l'exécution, ce sont les sources qui sont importées.
        wanted = f".[{','.join(extras)}]" if extras else "."
        steps.append(f"pip install --no-cache-dir '{wanted}'")
    if grouped:
        steps.append(f"pip install --no-cache-dir {shlex.join(grouped)}")
    return (f"FROM {BASE_IMAGE}\nCOPY cbom/project /deps\nWORKDIR /deps\n"
            f"RUN {' && '.join(steps)}\n")


def image_tag(target: Path) -> str:
    """L'image n'est reconstruite que si les dépendances changent."""
    digest = hashlib.sha256(dockerfile(target).encode())
    for path in dependency_files(target):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return f"cbom-run:{digest.hexdigest()[:16]}"


def context(target: Path, project: bytes) -> bytes:
    """Contexte de construction : la copie du projet (déjà filtrée) et le Dockerfile."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(project)) as source, tarfile.open(fileobj=buffer, mode="w") as bundle:
        for member in source.getmembers():
            bundle.addfile(member, source.extractfile(member) if member.isfile() else None)
        content = dockerfile(target).encode()
        entry = tarfile.TarInfo("Dockerfile")
        entry.size, entry.mode = len(content), 0o644
        bundle.addfile(entry, io.BytesIO(content))
    return buffer.getvalue()
