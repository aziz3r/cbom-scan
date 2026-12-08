"""Socle commun aux analyseurs JavaScript/TypeScript et Java.

Un seul parcours construit les parents et les portées : aucune requête ne remonte
ensuite l'arbre depuis la racine, ce qui garde un coût linéaire.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from tree_sitter import Node

from ..models import Asset, BlindSpot
from .pyresolve import MAX_TREE_DEPTH, TreeTooDeep, text

PASSWORD_RE = re.compile(r"pass(word|wd|phrase)|mot_?de_?passe|(^|_)(pwd|mdp)(_|$)|(?<=[a-z])Pwd\b|^pwd", re.I)
SECRET_RE = re.compile(
    r"token|secret|password|passwd|nonce|salt|api_?key|session_?(id|key)|(^|_)(otp|key|iv|pin|mdp|pwd)(_|$)",
    re.I,
)
KDF_IMPLEMENTATION_RE = re.compile(r"kdf|bcrypt|scrypt|argon|derive|prf|hmac", re.I)

PBKDF2_MINIMUM = {"SHA-1": 1_300_000, "SHA-256": 600_000, "SHA-512": 210_000}

HASH_ALIASES = {
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha512256": "SHA-512/256",
    "sha512224": "SHA-512/224", "sha3224": "SHA3-224", "sha3256": "SHA3-256", "sha3384": "SHA3-384",
    "sha3512": "SHA3-512", "shake128": "SHAKE128", "shake256": "SHAKE256",
    "shake128256": "SHAKE128", "shake256512": "SHAKE256",  # commons-codec : shake128_256
}


def hash_name(value: object) -> str | None:
    """« SHA-256 », « sha256 », « RSA-SHA1 » -> nom canonique."""
    if not isinstance(value, str):
        return None
    cleaned = value.lower().removeprefix("rsa-")
    return HASH_ALIASES.get(re.sub(r"[-_/]", "", cleaned))


@dataclass(frozen=True)
class Binding:
    kind: str  # import | value | member | other
    fqn: str = ""
    node: Node | None = None


class Scope:
    def __init__(self, parent: Scope | None, kind: str, name: str = ""):
        self.parent = parent
        self.kind = kind
        self.name = name
        self.bindings: dict[str, list[Binding]] = {}
        self.merged: dict[str, Binding] = {}

    def bind(self, name: str, binding: Binding) -> None:
        self.bindings.setdefault(name, []).append(binding)

    def names(self) -> list[str]:
        found: list[str] = []
        scope: Scope | None = self
        while scope is not None:
            if scope.name:
                found.append(scope.name)
            scope = scope.parent
        return found

    def lookup(self, name: str) -> Binding | None:
        scope: Scope | None = self
        while scope is not None:
            found = scope.bindings.get(name)
            if found:
                cached = scope.merged.get(name)
                if cached is None:
                    cached = scope.merged[name] = _merge(found)
                return cached
            scope = scope.parent
        return None


def _merge(bindings: list[Binding]) -> Binding:
    """Deux liaisons différentes d'un même nom : on ne devine pas."""
    first = bindings[0]
    if len(bindings) == 1:
        return first
    if all(b.kind == "import" and b.fqn == first.fqn for b in bindings):
        return first
    if all(b.kind == "value" for b in bindings) and len({text(b.node) for b in bindings}) == 1:
        return first
    return Binding("other")


class SourceTree:
    """Parents et portées calculés en un seul parcours."""

    scope_types: frozenset[str] = frozenset()

    def __init__(self, root: Node):
        self.root = root
        self.module = Scope(None, "module")
        self.parents: dict[int, Node] = {}
        self.scopes: dict[int, Scope] = {root.id: self.module}
        self.nodes: list[Node] = []
        stack: list[tuple[Node, Scope, int]] = [(root, self.module, 0)]
        while stack:
            node, scope, depth = stack.pop()
            if depth > MAX_TREE_DEPTH:
                raise TreeTooDeep(f"imbrication supérieure à {MAX_TREE_DEPTH} niveaux")
            self.nodes.append(node)
            self.scopes[node.id] = scope
            inner = scope
            if node.type in self.scope_types:
                inner = Scope(scope, node.type, text(node.child_by_field_name("name")))
            self.declare(node, scope, inner)
            for child in reversed(node.named_children):
                self.parents[child.id] = node
                stack.append((child, inner, depth + 1))

    def declare(self, node: Node, scope: Scope, inner: Scope) -> None:
        raise NotImplementedError

    def parent(self, node: Node | None) -> Node | None:
        return self.parents.get(node.id) if node is not None else None

    def scope_of(self, node: Node) -> Scope:
        return self.scopes.get(node.id, self.module)


class Collector:
    """Accumule actifs et zones aveugles d'un fichier."""

    def __init__(self, source: bytes, path: str):
        self.path = path
        self.lines = source.decode("utf-8", "replace").split("\n")
        self.assets: list[Asset] = []
        self.blind_spots: list[BlindSpot] = []

    def emit(self, node: Node, algorithm: str, **kwargs: object) -> Asset:
        row = node.start_point[0]
        context = " ".join(self.lines[row].split())[:300] if row < len(self.lines) else ""
        asset = Asset(algorithm=algorithm, path=self.path, line=row + 1, context=context, **kwargs)  # type: ignore[arg-type]
        self.assets.append(asset)
        return asset

    def blind(self, node: Node | None, reason: str) -> None:
        line = node.start_point[0] + 1 if node is not None else 1
        self.blind_spots.append(BlindSpot(self.path, line, reason))

    def pbkdf2(self, node: Node, digest: str | None, iterations: object, symbol: str) -> None:
        flags: set[str] = set()
        extra: dict[str, object] = {"hash": digest or "inconnu"}
        if type(iterations) is int:
            extra["iterations"] = iterations
            if iterations < PBKDF2_MINIMUM.get(digest or "SHA-256", 600_000):
                flags.add("low-iterations")
        else:
            flags.add("unknown-iterations")
        self.emit(node, "PBKDF2", usage="kdf", symbol=symbol, flags=flags, extra=extra)

    def unresolved(self, node: Node, symbol: str, usage: str = "unknown") -> None:
        self.emit(node, "unknown", usage=usage, symbol=symbol, confidence="low", flags={"unresolved"})

    def hmac(self, node: Node, digest: str | None, symbol: str) -> None:
        if digest:
            self.emit(node, f"HMAC-{digest}", usage="mac", symbol=symbol)
        else:
            self.emit(node, "HMAC", usage="mac", symbol=symbol, confidence="low", flags={"unresolved"})

    def key(self, node: Node, algorithm: str, size: object, usage: str, symbol: str) -> None:
        known = type(size) is int
        self.emit(node, algorithm, key_size=size if known else None, usage=usage, symbol=symbol,
                  confidence="high" if known else "low", flags=set() if known else {"unresolved"})
