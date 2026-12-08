"""Index du projet : suivre les valeurs d'un fichier à l'autre.

Tout est **paresseux** : un autre fichier n'est lu que si un nom y renvoie. Rien
n'est exécuté. En cas d'ambiguïté (deux modules candidats, valeurs divergentes),
la réponse est « inconnu ».
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Un module qui ne mentionne rien de tout cela ne peut pas réexporter une primitive.
_CRYPTO_MENTION = re.compile(
    rb"hashlib|hmac|ssl|jwt|jose|crypto|Crypto|requests|httpx|OpenSSL|bcrypt|argon2|random|md5|sha")
MAX_CALLER_FILES = 200
_JS_SUFFIXES = (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", ".cts")


@dataclass
class ModuleFacts:
    """Ce qu'un module met à disposition des autres."""

    constants: dict[str, Any] = field(default_factory=dict)  # nom -> valeur littérale
    aliases: dict[str, str] = field(default_factory=dict)  # nom -> nom qualifié (réexport)


class Project:
    def __init__(self, files: dict[str, Path], max_bytes: int = 5_000_000):
        self.files = files  # chemin relatif (séparateur « / ») -> chemin réel
        self.max_bytes = max_bytes
        self._python: dict[str, str | None] | None = None
        self._facts: dict[str, ModuleFacts] = {}
        self._loading: set[str] = set()
        self._packages: dict[str, str] | None = None
        self._java: dict[str, str | None] | None = None
        self._calls: dict[tuple[str, str], list[dict[Any, Any]] | None] = {}
        self._contents: dict[str, bytes | None] = {}  # un fichier consulté n'est lu qu'une fois
        self._mentions: dict[str, bool] = {}

    def read(self, relative: str) -> bytes | None:
        if relative not in self._contents:
            self._contents[relative] = self._load(relative)
        return self._contents[relative]

    def _load(self, relative: str) -> bytes | None:
        path = self.files.get(relative)
        if path is None:
            return None
        try:
            return path.read_bytes() if path.stat().st_size <= self.max_bytes else None
        except OSError:
            return None

    # ── Python ────────────────────────────────────────────────────────────
    @property
    def python_modules(self) -> dict[str, str | None]:
        """Nom pointé -> fichier. Les suffixes ambigus valent None."""
        if self._python is None:
            exact: dict[str, str] = {}
            suffixes: dict[str, str | None] = {}
            for relative in sorted(self.files):
                if not relative.endswith(".py"):
                    continue
                parts = relative[:-3].split("/")
                if parts[-1] == "__init__":
                    parts = parts[:-1]
                if not parts:
                    continue
                exact[".".join(parts)] = relative
                for start in range(1, len(parts)):  # disposition « src/ » ou racine plus haute
                    name = ".".join(parts[start:])
                    suffixes[name] = None if name in suffixes else relative
            self._python = {**suffixes, **exact}
        return self._python

    def split_python(self, fqn: str) -> tuple[str, str] | None:
        """« paquet.config.ALGO » -> (fichier de paquet.config, « ALGO »)."""
        parts = fqn.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            relative = self.python_modules.get(".".join(parts[:cut]))
            if relative is not None:
                return (relative, ".".join(parts[cut:])) if len(parts) - cut == 1 else None
        return None

    def may_reexport_crypto(self, relative: str) -> bool:
        """Pré-filtre : évite d'analyser chaque module importé d'un grand projet."""
        known = self._mentions.get(relative)
        if known is None:
            data = self.read(relative)
            known = self._mentions[relative] = data is not None and _CRYPTO_MENTION.search(data) is not None
        return known

    def python_facts(self, relative: str) -> ModuleFacts:
        if relative in self._facts:
            return self._facts[relative]
        if relative in self._loading:  # import circulaire
            return ModuleFacts()
        self._loading.add(relative)
        try:
            from .analyzers.python_analyzer import module_facts

            data = self.read(relative)
            facts = module_facts(data, relative, self) if data is not None else ModuleFacts()
        finally:
            self._loading.discard(relative)
        self._facts[relative] = facts
        return facts

    def python_calls(self, relative: str, function: str) -> list[dict[Any, Any]] | None:
        """Arguments constants de tous les appels à `function`, définie dans `relative`.

        None si un appel passe une valeur inconnue : on ne conclut alors rien.
        """
        key = (relative, function)
        if key not in self._calls:
            self._calls[key] = None  # protège contre la récursion
            from .analyzers.python_analyzer import call_arguments

            needle = function.encode()
            module = Path(relative).stem if not relative.endswith("__init__.py") else Path(relative).parent.name
            calls: list[dict[Any, Any]] = []
            examined = 0
            for other in sorted(self.files):
                if not other.endswith(".py"):
                    continue
                data = self.read(other)
                if data is None or needle not in data:
                    continue
                if other != relative and module.encode() not in data:
                    continue
                examined += 1
                if examined > MAX_CALLER_FILES:
                    return None
                calls += call_arguments(data, other, self, relative, function)
            self._calls[key] = calls
        return self._calls[key]

    # ── JavaScript et TypeScript ──────────────────────────────────────────
    @property
    def packages(self) -> dict[str, str]:
        """Dossier contenant un package.json -> nom du paquet."""
        if self._packages is None:
            self._packages = {}
            for relative in sorted(self.files):
                if relative.rsplit("/", 1)[-1] != "package.json":
                    continue
                try:
                    name = json.loads(self.read(relative) or b"{}").get("name")
                except (ValueError, AttributeError, RecursionError):
                    continue
                if isinstance(name, str):
                    self._packages[posixpath.dirname(relative)] = name
        return self._packages

    def js_module(self, importer: str, specifier: str) -> str | None:
        """Résout « ./x » : fichier du projet, ou « paquet:nom » pour la racine d'un paquet."""
        target = posixpath.normpath(posixpath.join(posixpath.dirname(importer), specifier))
        if target.startswith(".."):
            return None
        target = "" if target == "." else target
        if (target in self.packages and target != posixpath.dirname(importer)) or \
                (specifier.rstrip("/") in {"..", "."} and target in self.packages):
            return f"paquet:{self.packages[target]}"
        directory = posixpath.dirname(target)
        if posixpath.basename(target).removesuffix(".js") == "index" and directory in self.packages \
                and directory != posixpath.dirname(importer):
            return f"paquet:{self.packages[directory]}"
        candidates = [target, *(target + s for s in _JS_SUFFIXES), *(f"{target}/index{s}" for s in _JS_SUFFIXES)]
        if target.endswith((".js", ".mjs", ".cjs")):  # TypeScript importe « ./x.js » pour « x.ts »
            candidates += [target.rsplit(".", 1)[0] + s for s in (".ts", ".tsx", ".mts", ".cts")]
        return next((c for c in candidates if c in self.files and c.endswith(_JS_SUFFIXES)), None)

    def js_facts(self, relative: str) -> ModuleFacts:
        if relative in self._facts:
            return self._facts[relative]
        if relative in self._loading:
            return ModuleFacts()
        self._loading.add(relative)
        try:
            from .analyzers.javascript_analyzer import module_facts

            data = self.read(relative)
            facts = module_facts(data, relative, self) if data is not None else ModuleFacts()
        finally:
            self._loading.discard(relative)
        self._facts[relative] = facts
        return facts

    # ── Java ──────────────────────────────────────────────────────────────
    def java_constant(self, class_name: str, constant: str) -> Any:
        """Valeur de `static final` d'une classe du projet, si la classe est unique."""
        if self._java is None:
            index: dict[str, str | None] = {}
            for path in sorted(self.files):
                if path.endswith(".java"):
                    name = Path(path).stem
                    index[name] = None if name in index else path
            self._java = index
        relative = self._java.get(class_name)
        if relative is None:
            return None
        if relative not in self._facts:
            from .analyzers.java_analyzer import module_facts

            data = self.read(relative)
            self._facts[relative] = module_facts(data, relative) if data is not None else ModuleFacts()
        return self._facts[relative].constants.get(constant)


def python_package_of(relative: str, level: int) -> str | None:
    """Paquet désigné par un import relatif de `level` points depuis `relative`."""
    parts = relative.split("/")[:-1]
    if level - 1 > len(parts):
        return None
    return ".".join(parts[: len(parts) - (level - 1)])


def looks_like_identifier(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_]\w*", name))
