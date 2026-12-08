"""Atteindre les lignes cryptographiques que les tests n'ont pas parcourues.

Lancé **uniquement dans le conteneur**. Pour chaque ligne visée, la fonction qui la
contient est appelée avec des valeurs inventées, tirées surtout des constantes que
le code compare. Autonome : bibliothèque standard seulement.

Une valeur inventée peut ne jamais se produire en réalité : ce qui est obtenu ainsi
renseigne, mais ne bloque pas.
"""

import ast
import asyncio
import contextlib
import importlib
import inspect
import io
import itertools
import json
import os
import random
import signal
import subprocess
import sys
import time

ATTEMPTS = 400
SECONDS_PER_FUNCTION = 8
SECONDS_PER_FILE = 30
SECONDS_PER_CALL = 1
SEED = 2026  # mêmes essais d'une exécution à l'autre
BASIC = [None, True, False, 0, 1, -1, 8, 16, 32, 128, 256, 1024, 2048, "", "a", "test", b"", b"x", b"k" * 16,
         b"k" * 32, [], {}]


class _Stop(BaseException):
    pass


class Stub:
    """Objet factice portant les attributs que la fonction consulte."""

    def __init__(self, values):
        self.__dict__.update(values)

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return None


# ── lecture du code ─────────────────────────────────────────────────────────
def definitions(body):
    """Instructions du module, y compris celles rangées dans un « if » ou un « try »."""
    for node in body:
        if isinstance(node, (ast.If, ast.Try, ast.With)):
            for name in ("body", "orelse", "finalbody"):
                yield from definitions(getattr(node, name, []))
            for handler in getattr(node, "handlers", []):
                yield from definitions(handler.body)
        else:
            yield node


def enclosing(tree, line):
    """(classe ou None, fonction) la plus externe contenant la ligne ; None au niveau du module."""
    for node in definitions(tree.body):
        if node.lineno <= line <= (node.end_lineno or node.lineno):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return None, node
            if isinstance(node, ast.ClassDef):
                for child in definitions(node.body):
                    if (isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and child.lineno <= line <= (child.end_lineno or child.lineno)):
                        return node, child
    return None


def constants(*nodes):
    """Valeurs écrites dans le code : ce sont elles qui ouvrent les branches."""
    found = []
    for node in nodes:
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, (str, int, bytes)):
                value = child.value
                if isinstance(value, bool) or (isinstance(value, (str, bytes)) and len(value) > 200):
                    continue
                variants = [value, value.encode()] if isinstance(value, str) else [value]
                if isinstance(value, int):
                    variants += [value - 1, value + 1]
                found += [v for v in variants if v not in found]
    return found[:60]


def accesses(function, name):
    """(attributs, clés) consultés sur un paramètre."""
    attributes, keys = [], []
    for node in ast.walk(function):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == name:
            attributes.append(node.attr)
        elif (isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == name
              and isinstance(node.slice, ast.Constant)):
            keys.append(node.slice.value)
    return sorted(set(attributes)), sorted(set(keys), key=repr)


def environment_names(tree):
    found = set()
    for node in ast.walk(tree):
        target = None
        if isinstance(node, ast.Call) and ast.unparse(node.func) in {"os.getenv", "os.environ.get", "getenv"}:
            target = node.args[0] if node.args else None
        elif isinstance(node, ast.Subscript) and ast.unparse(node.value) in {"os.environ", "environ"}:
            target = node.slice
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            found.add(target.value)
    return sorted(found)


def dictionary_keys(node):
    """Clés que la fonction cherche dans un dictionnaire : « kty », « crv »…"""
    found = []
    for child in ast.walk(node):
        key = None
        if isinstance(child, ast.Subscript):
            key = child.slice
        elif isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == "get":
            key = child.args[0] if child.args else None
        elif isinstance(child, ast.Compare) and isinstance(child.ops[0], (ast.In, ast.NotIn)):
            key = child.left
        if isinstance(key, ast.Constant) and isinstance(key.value, str) and key.value not in found:
            found.append(key.value)
    return found[:12]


def looked_up_key(node):
    """« obj["k"] » ou « obj.get("k") » → « k »."""
    key = None
    if isinstance(node, ast.Subscript):
        key = node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
        key = node.args[0] if node.args else None
    return key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else None


def expected_values(function):
    """Pour chaque clé, les valeurs auxquelles le code la compare."""
    aliases = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and looked_up_key(node.value) is not None:
            aliases.update({t.id: looked_up_key(node.value) for t in node.targets if isinstance(t, ast.Name)})
    found = {}
    for node in ast.walk(function):
        if not isinstance(node, ast.Compare):
            continue
        left, right = node.left, node.comparators[0]
        key = aliases.get(left.id) if isinstance(left, ast.Name) else looked_up_key(left)
        if key is None:
            continue
        items = right.elts if isinstance(right, (ast.Tuple, ast.List, ast.Set)) else [right]
        found.setdefault(key, []).extend(i.value for i in items if isinstance(i, ast.Constant))
    return {key: values for key, values in found.items() if values}


def real_keys():
    """De vraies clés jetables : le code cryptographique en attend souvent."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x25519
    except Exception:
        return []
    private = [rsa.generate_private_key(public_exponent=65537, key_size=2048), ec.generate_private_key(ec.SECP256R1()),
               ed25519.Ed25519PrivateKey.generate(), ed448.Ed448PrivateKey.generate(),
               x25519.X25519PrivateKey.generate()]
    found = []
    for key in private:
        public = key.public_key()
        found += [key, public, public.public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo),
                  key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())]
    return found


def mapping(rng, keys, values, expected):
    """Dictionnaire (ou son JSON) portant les clés que le code consulte."""
    texts = [v for v in values if isinstance(v, (str, int))] + ["AAAA", "A" * 43, "A" * 76]
    made = {key: rng.choice(expected[key] if key in expected and rng.random() < 0.8 else texts)
            for key in keys if rng.random() < 0.85}
    return made if rng.random() < 0.7 else json.dumps(made)


# ── génération ──────────────────────────────────────────────────────────────
def pool(parameter, values):
    candidates = values + BASIC
    if parameter.default is not inspect.Parameter.empty:
        candidates = [parameter.default, *candidates]
    wanted = parameter.annotation
    kinds = {"str": str, "bytes": bytes, "int": int, "bool": bool}
    kind = kinds.get(wanted if isinstance(wanted, str) else getattr(wanted, "__name__", ""))
    if kind is not None:
        typed = [v for v in candidates if type(v) is kind]
        return typed or candidates
    return candidates


def argument(rng, parameter, function, values, objects=()):
    looked_up = dictionary_keys(function)
    if looked_up and rng.random() < 0.25:
        return mapping(rng, looked_up, values, expected_values(function))
    if objects and rng.random() < 0.2:
        return rng.choice(objects)
    attributes, keys = accesses(function, parameter.name)
    plain = [v for v in values + BASIC if not isinstance(v, (list, dict))]
    if attributes and not all(hasattr(str, a) or hasattr(bytes, a) or hasattr(dict, a) for a in attributes):
        return Stub({a: rng.choice(plain) for a in attributes})
    if keys:
        return {k: rng.choice(plain) for k in keys}
    return rng.choice(pool(parameter, values))


def arguments(rng, callable_object, node, values, objects=()):
    positional, named = [], {}
    try:
        parameters = inspect.signature(callable_object).parameters.values()
    except (TypeError, ValueError):
        return positional, named
    for parameter in parameters:
        if parameter.kind in (parameter.VAR_POSITIONAL, parameter.VAR_KEYWORD):
            continue
        if parameter.default is not inspect.Parameter.empty and rng.random() < 0.3:
            continue
        value = argument(rng, parameter, node, values, objects)
        if parameter.kind is parameter.KEYWORD_ONLY or named or parameter.default is not inspect.Parameter.empty:
            named[parameter.name] = value
        else:
            positional.append(value)
    return positional, named


def module_name(path):
    parts = path[:-3].split("/")
    if parts[0] == "src" and len(parts) > 1:
        parts = parts[1:]
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


# ── exécution d'une fonction ────────────────────────────────────────────────
def explore(path, lines):
    root = os.getcwd()
    file = os.path.realpath(os.path.join(root, path))
    with open(file, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    remaining = set(lines)

    def reached(line):
        remaining.discard(line)
        with open(os.environ["CBOM_TRACE_FILE"], "a", encoding="utf-8") as log:  # écrit tout de suite
            log.write(json.dumps({"language": "Python", "path": path, "executed": [line]}) + "\n")

    def local(frame, event, arg):
        if event == "line" and frame.f_lineno in remaining:
            reached(frame.f_lineno)
        return local

    def tracer(frame, event, arg):
        if os.path.realpath(frame.f_code.co_filename) != file:
            return None
        return local(frame, "line", arg) if event == "line" else local

    def alarm(signum, stack):
        raise _Stop()

    signal.signal(signal.SIGALRM, alarm)
    sys.path[:0] = [root, os.path.join(root, "src")]
    sys.settrace(tracer)
    signal.alarm(SECONDS_PER_CALL * 3)
    module = importlib.import_module(module_name(path))
    signal.alarm(0)

    found = {enclosing(tree, line) for line in lines} - {None}
    rng = random.Random(SEED)  # noqa: S311 - reproductible, aucun secret
    objects = real_keys()
    for owner, node in sorted(found, key=lambda pair: pair[1].lineno):
        values = constants(node, *([owner] if owner else []),
                           *[n for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))])
        variables = environment_names(tree)
        wanted = {line for line in lines if node.lineno <= line <= (node.end_lineno or node.lineno)}
        deadline = time.monotonic() + SECONDS_PER_FUNCTION / 2
        for _ in itertools.repeat(None, ATTEMPTS):
            if not wanted & remaining or time.monotonic() > deadline:
                break
            for name in variables:
                choice = rng.choice([None, "", "1", *[v for v in values if isinstance(v, str) and "\0" not in v]])
                os.environ.pop(name, None)
                if choice is not None:
                    os.environ[name] = choice
            signal.alarm(SECONDS_PER_CALL)
            try:
                call(rng, module, owner, node, values, objects)
            except BaseException:  # une valeur inventée peut tout provoquer
                pass
            finally:
                signal.alarm(0)
    sys.settrace(None)


def call(rng, module, owner, node, values, objects):
    if owner is None:
        target = getattr(module, node.name)
    else:
        cls = getattr(module, owner.name)
        raw = inspect.getattr_static(cls, node.name)
        if isinstance(raw, (staticmethod, classmethod)):
            target = getattr(cls, node.name)
        else:
            initial = next((n for n in owner.body
                            if isinstance(n, ast.FunctionDef) and n.name == "__init__"), node)
            positional, named = arguments(rng, cls, initial, values, objects)
            instance = cls(*positional, **named)
            if node.name == "__init__":
                return
            target = getattr(instance, node.name)
    positional, named = arguments(rng, target, node, values, objects)
    result = target(*positional, **named)
    if inspect.iscoroutine(result):
        asyncio.run(result)
    elif inspect.isgenerator(result):
        list(itertools.islice(result, 50))


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--one":
        path, lines = json.loads(sys.argv[2])
        silent = io.StringIO()
        with (contextlib.suppress(BaseException), contextlib.redirect_stdout(silent),
              contextlib.redirect_stderr(silent)):
            explore(path, lines)
        return
    deadline = time.monotonic() + float(os.environ.get("CBOM_EXPLORE_SECONDS", "60"))
    targets = {}
    for path, line in json.loads(os.environ.get("CBOM_TARGETS", "[]")):
        targets.setdefault(path, []).append(line)
    for path, lines in sorted(targets.items()):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        # Un processus par fichier : un plantage ou un blocage n'arrête pas le reste.
        with contextlib.suppress(subprocess.TimeoutExpired):
            command = [sys.executable, __file__, "--one", json.dumps([path, lines])]
            subprocess.run(command,  # noqa: S603
                           timeout=min(SECONDS_PER_FILE, remaining), stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


if __name__ == "__main__":
    main()
