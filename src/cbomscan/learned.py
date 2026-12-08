"""La base apprise : ce que les exécutions ont révélé et que la lecture ne voit pas.

Deux sortes d'entrées, dans `cbom-learned.yml` à la racine du projet :
- `library` : une fonction d'une bibliothèque inconnue utilise tel algorithme ;
- `function` : une fonction du projet en utilise un que la lecture ne trouve pas.

Une entrée nouvelle est `pending` : elle ajoute une alerte « à vérifier », jamais
bloquante. `confirmed` la fait juger comme le reste ; `rejected` la tait. La base ne
retire jamais une alerte issue du code, et n'apprend rien des valeurs inventées.
"""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import re
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import Asset

FILE_NAME = "cbom-learned.yml"
STATUSES = ("pending", "confirmed", "rejected")
MAX_ENTRIES = 500
MAX_BYTES = 1_000_000
# Déjà comprises par la lecture : rien à apprendre d'elles.
KNOWN_LIBRARIES = {"hashlib", "hmac", "ssl", "cryptography", "Crypto", "Cryptodome", "OpenSSL", "jwt", "jose",
                   "requests", "httpx", "urllib3", "bcrypt", "argon2", "random", "secrets", "pytest", "_pytest",
                   "pluggy", "unittest"}
_NAME = re.compile(r"[A-Za-z_][\w.]*")
_TEST_FILE = re.compile(r"(^|/)(tests?/|test_[^/]*$|conftest\.py$)|_test\.py$")
_HEADER = """# Base apprise par cbom-scan à partir des exécutions. À versionner avec le projet.
# status : pending (à vérifier, ne bloque pas) | confirmed (jugé comme le reste) | rejected (ignoré)
"""


class LearnedError(ValueError):
    pass


@dataclass
class Entry:
    kind: str  # library | function
    target: str  # « module:fonction » (bibliothèque) ou « chemin:fonction » (projet)
    algorithm: str
    status: str = "pending"
    first_seen: str = ""
    evidence: str = ""
    code: str = ""  # empreinte de la fonction du projet : si elle change, la preuve est périmée

    @property
    def key(self) -> tuple[str, str, str]:
        return self.kind, self.target, self.algorithm


def load(path: Path) -> list[Entry]:
    if not path.is_file() or path.is_symlink():
        return []
    try:
        if path.stat().st_size > MAX_BYTES:
            raise LearnedError(f"{path} : fichier trop volumineux")
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        entries = [Entry(**{k: str(v) for k, v in item.items()}) for item in data.get("entries", [])]
    except (OSError, yaml.YAMLError, TypeError, AttributeError) as error:
        raise LearnedError(f"base apprise illisible ({path}) : {error}") from error
    for entry in entries:
        if entry.status not in STATUSES or entry.kind not in {"library", "function"} or ":" not in entry.target:
            raise LearnedError(f"{path} : entrée invalide pour « {entry.target} » (status : {', '.join(STATUSES)})")
    return entries


def save(path: Path, entries: list[Entry]) -> None:
    if path.is_symlink():
        raise LearnedError(f"{path} : lien symbolique refusé")
    items = [{k: v for k, v in asdict(e).items() if v} for e in sorted(entries, key=lambda e: e.key)]
    path.write_text(_HEADER + yaml.safe_dump({"version": 1, "entries": items}, sort_keys=False,
                                             allow_unicode=True), encoding="utf-8")


# ── lecture du code ─────────────────────────────────────────────────────────
def _parse(content: str) -> ast.Module | None:
    try:
        return ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def functions(tree: ast.AST, prefix: str = "") -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """(nom qualifié, nœud) de chaque fonction et méthode."""
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield prefix + node.name, node
        elif isinstance(node, ast.ClassDef):
            yield from functions(node, f"{prefix}{node.name}.")
        else:
            yield from functions(node, prefix)


def _fingerprint(node: ast.AST) -> str:
    return hashlib.sha256(ast.dump(node).encode()).hexdigest()[:16]


def _imports(tree: ast.Module) -> dict[str, str]:
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]  # « import a.b » ne lie que « a »
                names[alias.asname or top] = alias.name if alias.asname else top
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def _dotted(node: ast.expr, names: dict[str, str]) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name) or node.id not in names:
        return None
    return ".".join([names[node.id], *reversed(parts)])


def _matches(called: str, target: str) -> bool:
    """« lib.protect » correspond à « lib._impl:protect » : mêmes paquet et fonction (réexports)."""
    module, _, function = target.partition(":")
    function = function.removesuffix(".__init__")
    return called.split(".")[0] == module.split(".")[0] and (called == f"{module}.{function}"
                                                           or called.endswith(f".{function}"))


def find(content: str, path: str, entries: list[Entry], unresolved: set[int]) -> list[Asset]:
    """Ce que la base sait de ce fichier Python. `unresolved` : lignes où la lecture a douté."""
    active = [e for e in entries if e.status != "rejected"]
    wanted = [e for e in active if (e.kind == "library" and e.target.split(".")[0].split(":")[0] in content)
              or (e.kind == "function" and e.target.partition(":")[0] == path)]
    tree = _parse(content) if wanted else None
    if tree is None:
        return []
    lines = content.split("\n")
    found: list[Asset] = []

    def add(entry: Entry, line: int, symbol: str, trusted: bool) -> None:
        flags = {"from-learned"} if trusted and entry.status == "confirmed" else {"from-learned", "learned"}
        found.append(Asset(
            algorithm=entry.algorithm, path=path, line=line, symbol=symbol, flags=flags,
            confidence="medium" if trusted else "low", context=f"learned:{entry.target}:{entry.algorithm}"
            if entry.kind == "library" else " ".join(lines[line - 1].split())[:300]))

    names = _imports(tree)
    calls = [(node.lineno, called) for node in ast.walk(tree)
             if isinstance(node, ast.Call) and (called := _dotted(node.func, names)) is not None]
    defined = dict(functions(tree))
    for entry in wanted:
        if entry.kind == "library":
            for line, called in calls:
                if _matches(called, entry.target):
                    add(entry, line, f"appris : {called} utilise {entry.algorithm}", True)
            continue
        name = entry.target.partition(":")[2]
        node = defined.get(name)
        if node is None:
            continue
        inside = sorted(n for n in unresolved if node.lineno <= n <= (node.end_lineno or node.lineno))
        current = entry.code == _fingerprint(node)
        stale = "" if current else " (la fonction a changé depuis)"
        add(entry, inside[0] if inside else node.lineno, f"appris : {name} a utilisé {entry.algorithm}{stale}", current)
    return found


# ── apprentissage ───────────────────────────────────────────────────────────
def learn(target: Path, observations: list[tuple[Asset, dict[str, Any]]], entries: list[Entry],
          today: dt.date) -> list[Entry]:
    """Nouvelles entrées tirées d'observations que la lecture du code n'explique pas."""
    known = {e.key for e in entries}
    new: list[Entry] = []
    sources: dict[str, dict[str, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for asset, event in observations:
        # Ce que font les tests eux-mêmes n'apprend rien sur le projet.
        if asset.algorithm == "unknown" or _TEST_FILE.search(asset.path) or len(entries) + len(new) >= MAX_ENTRIES:
            continue
        module, _, function = str(event.get("via", "")).partition(":")
        code = ""
        if function and _NAME.fullmatch(module) and _NAME.fullmatch(function):
            top = module.split(".")[0]
            if top in KNOWN_LIBRARIES or top.startswith("_"):
                continue
            kind, name = "library", f"{module}:{function}"
        else:
            function = str(event.get("function", ""))
            if not _NAME.fullmatch(function) or not asset.path.endswith(".py"):
                continue
            if asset.path not in sources:
                file = target / asset.path
                tree = _parse(file.read_text(encoding="utf-8", errors="replace")) if file.is_file() else None
                sources[asset.path] = dict(functions(tree)) if tree else {}
            node = sources[asset.path].get(function)
            if node is None:
                continue
            kind, name, code = "function", f"{asset.path}:{function}", _fingerprint(node)
        entry = Entry(kind, name, asset.algorithm, "pending", today.isoformat(),
                      f"{asset.path}:{asset.line} (exécution)", code)
        if entry.key not in known:
            known.add(entry.key)
            new.append(entry)
    return new
