"""Clés écrites en dur dans le code Python.

La valeur n'est jamais conservée ni affichée : seuls l'endroit et la fonction qui
la reçoit le sont.
"""

from __future__ import annotations

import ast
import re

from ..models import Asset
from .pyast import dotted, imports, parse

# fonction -> position de la clé (et son nom d'argument)
_AEAD = "cryptography.hazmat.primitives.ciphers.aead."
_ALGORITHMS = "cryptography.hazmat.primitives.ciphers.algorithms."
SINKS: dict[str, tuple[int, str]] = {
    **{_AEAD + name: (0, "key") for name in ("AESGCM", "AESCCM", "AESOCB3", "AESSIV", "AESGCMSIV",
                                             "ChaCha20Poly1305")},
    **{_ALGORITHMS + name: (0, "key") for name in ("AES", "AES128", "AES256", "TripleDES", "ChaCha20", "Camellia")},
    **{f"Crypto.Cipher.{name}.new": (0, "key") for name in ("AES", "DES", "DES3", "ARC4", "Blowfish", "ChaCha20")},
    "cryptography.fernet.Fernet": (0, "key"),
    "hmac.new": (0, "key"),
    "hmac.digest": (0, "key"),
    "jwt.encode": (1, "key"),
}
_TEST_FILE = re.compile(r"(^|/)(tests?/|test_[^/]*$|conftest\.py$)|_test\.py$")


def _literal(node: ast.expr, constants: dict[str, ast.expr]) -> bool:
    """Une chaîne ou des octets écrits dans le fichier, éventuellement répétés ou encodés."""
    if isinstance(node, ast.Name):
        bound = constants.get(node.id)
        return bound is not None and _literal(bound, {})
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes)) and len(node.value) > 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        return _literal(node.left, constants) or _literal(node.right, constants)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "encode":
        return _literal(node.func.value, constants)
    return False


def _constants(tree: ast.Module) -> dict[str, ast.expr]:
    """Noms du module affectés une seule fois."""
    found: dict[str, list[ast.expr]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    found.setdefault(target.id, []).append(node.value)
    return {name: values[0] for name, values in found.items() if len(values) == 1}


def find(content: str, path: str) -> list[Asset]:
    tree = parse(content)
    if tree is None:
        return []
    names = imports(tree)
    constants = _constants(tree)
    flags = {"hardcoded-key"} | ({"in-test"} if _TEST_FILE.search(path) else set())
    assets: list[Asset] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = dotted(node.func, names)
        if called is None or called not in SINKS:
            continue
        position, keyword = SINKS[called]
        value = node.args[position] if len(node.args) > position else next(
            (k.value for k in node.keywords if k.arg == keyword), None)
        if value is None or not _literal(value, constants):
            continue
        short = ".".join(called.split(".")[-2:])
        assets.append(Asset(algorithm="hardcoded-key", path=path, line=node.lineno, symbol=short, usage="key",
                            flags=set(flags), context=f"hardcoded-key:{called}"))
    return assets
