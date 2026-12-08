"""Crochets Python injectés par `cbom-trace` (PYTHONPATH). Autonome : n'importe pas cbomscan.

N'enregistre que le nom de l'algorithme, ses paramètres et la ligne appelante.
Aucune donnée, aucun mot de passe, aucune clé. Un crochet ne lève jamais d'erreur
et ne modifie pas le résultat de l'appel observé.
"""

import atexit
import functools
import hashlib
import json
import os
import sys

_OUTPUT = os.environ.get("CBOM_TRACE_FILE")
_ROOT = os.path.realpath(os.environ.get("CBOM_TRACE_ROOT", os.getcwd())) + os.sep
_HERE = os.path.dirname(os.path.abspath(__file__))
_SKIPPED = (os.sep + "site-packages" + os.sep, os.sep + "node_modules" + os.sep)
_seen = set()


def _project_path(name):
    """Chemin relatif d'un fichier du projet, sinon None."""
    if name.startswith("<"):
        return None
    path = os.path.realpath(name)
    if not path.startswith(_ROOT) or any(part in path for part in _SKIPPED):
        return None
    return path[len(_ROOT):].replace(os.sep, "/")


def _append(event):
    with open(_OUTPUT, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, sort_keys=True) + "\n")


def _install_line_tracking():
    """Noter quelles lignes du projet ont réellement tourné (Python 3.12+).

    Chaque ligne n'est signalée qu'une fois puis désactivée : le coût reste faible.
    """
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is None:
        return
    tool = next((number for number in (3, 4) if monitoring.get_tool(number) is None), None)
    if tool is None:
        return
    paths, pending, count = {}, {}, [0]

    def flush():
        try:
            for path in list(pending):
                _append({"language": "Python", "path": path, "executed": sorted(pending.pop(path))})
            count[0] = 0
        except Exception:
            pass

    def on_line(code, line):
        try:
            name = code.co_filename
            if name not in paths:
                paths[name] = _project_path(name)
            if paths[name] is not None:
                pending.setdefault(paths[name], set()).add(line)
                count[0] += 1
                if count[0] >= 500:
                    flush()
        except Exception:
            pass
        return monitoring.DISABLE

    monitoring.use_tool_id(tool, "cbom-trace")
    monitoring.register_callback(tool, monitoring.events.LINE, on_line)
    monitoring.set_events(tool, monitoring.events.LINE)
    atexit.register(flush)
    _append({"language": "Python", "tracking": "lines"})


def _location():
    """(chemin, ligne, fonction du projet, fonction de bibliothèque qu'elle a appelée)."""
    frame = sys._getframe(2)
    via, importing = None, False
    while frame is not None:
        name = frame.f_code.co_filename
        path = _project_path(name)
        if path is not None:
            return path, frame.f_lineno, frame.f_code.co_qualname if hasattr(frame.f_code, "co_qualname") else None, \
                None if importing else via
        if name.startswith("<frozen importlib"):
            importing = True  # la cryptographie d'un import n'est pas celle d'un appel
        elif not name.startswith("<") and os.path.dirname(os.path.abspath(name)) != _HERE:
            via = (str(frame.f_globals.get("__name__", "")), getattr(frame.f_code, "co_qualname", frame.f_code.co_name))
        frame = frame.f_back
    return None


def _record(api, algorithm, **details):
    try:
        where = _location()
        if where is None or not _OUTPUT:
            return
        event = {"language": "Python", "api": api, "algorithm": str(algorithm), "path": where[0], "line": where[1]}
        if where[2]:
            event["function"] = where[2]
        if where[3]:
            event["via"] = "{}:{}".format(*where[3])
        event.update({key: value for key, value in details.items() if value is not None})
        line = json.dumps(event, sort_keys=True)
        if line not in _seen:
            _seen.add(line)
            with open(_OUTPUT, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
    except Exception:
        pass


def _wrap(owner, name, observe):
    original = getattr(owner, name, None)
    if original is None:
        return

    def wrapper(*args, **kwargs):
        result = original(*args, **kwargs)  # l'appel réel d'abord : ses erreurs restent les siennes
        try:
            observe(args, kwargs, result)
        except Exception:
            pass
        return result

    try:
        functools.update_wrapper(wrapper, original, updated=())
        setattr(owner, name, wrapper)
    except (AttributeError, TypeError):
        pass


def _argument(args, kwargs, position, name, default=None):
    return kwargs.get(name, args[position] if len(args) > position else default)


def _hash_label(value):
    if isinstance(value, str):
        return value
    return getattr(value, "name", None) or getattr(value, "__name__", "").replace("openssl_", "") or "unknown"


def _install_stdlib():
    import hashlib
    import hmac
    import ssl

    for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384",
                 "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s"):
        def observe(args, kwargs, result, name=name):
            secure = kwargs.get("usedforsecurity", True)
            _record(f"hashlib.{name}", name, security=None if secure else "no")

        _wrap(hashlib, name, observe)
    _wrap(hashlib, "new", lambda a, k, r: _record("hashlib.new", _argument(a, k, 0, "name")))
    _wrap(hashlib, "pbkdf2_hmac", lambda a, k, r: _record(
        "hashlib.pbkdf2_hmac", "PBKDF2", hash=_argument(a, k, 0, "hash_name"),
        iterations=_argument(a, k, 3, "iterations")))
    _wrap(hashlib, "scrypt", lambda a, k, r: _record("hashlib.scrypt", "scrypt"))
    for name, position, keyword in (("new", 2, "digestmod"), ("digest", 2, "digest")):
        _wrap(hmac, name, lambda a, k, r, p=position, w=keyword, n=name: _record(
            f"hmac.{n}", "HMAC", hash=_hash_label(_argument(a, k, p, w))))
    _wrap(ssl, "_create_unverified_context", lambda a, k, r: _record("ssl._create_unverified_context",
                                                                      "TLS-unverified"))

    def observe_tls(args, kwargs, result):
        context = args[0]
        if context.verify_mode == ssl.CERT_NONE and not kwargs.get("server_side"):
            _record("ssl.wrap_socket", "TLS-unverified")
        if context.minimum_version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.SSLv3):
            _record("ssl.wrap_socket", context.minimum_version.name.replace("_", "."))

    for name in ("wrap_socket", "wrap_bio"):
        _wrap(ssl.SSLContext, name, observe_tls)


_SALT = os.urandom(16)
_blake2b = hashlib.blake2b  # pris avant la pose des crochets : le mouchard ne s'observe pas
_nonces = {}  # empreinte de (clé, nonce) -> empreinte du message ; jamais écrites


def _digest(*parts):
    state = _blake2b(key=_SALT)
    for part in parts:
        data = bytes(part)
        state.update(len(data).to_bytes(8, "big") + data)
    return state.digest()


def _watch_nonces(module, name):
    """Signaler une même clé et un même nonce employés pour deux messages différents."""
    original = getattr(module, name, None)
    if original is None:
        return

    class Watched:
        def __init__(self, key, *args, **kwargs):
            self._inner = original(key, *args, **kwargs)
            self._key = _digest(key)

        def encrypt(self, nonce, data, associated_data):
            result = self._inner.encrypt(nonce, data, associated_data)
            try:
                place = _digest(self._key, nonce)
                message = _digest(data, associated_data or b"")
                if _nonces.setdefault(place, message) != message:
                    _record(f"{name}.encrypt", "nonce-reuse")
            except Exception:
                pass
            return result

        def __getattr__(self, attribute):
            return getattr(self._inner, attribute)

    for attribute in ("generate_key",):
        if hasattr(original, attribute):
            setattr(Watched, attribute, staticmethod(getattr(original, attribute)))
    Watched.__name__ = Watched.__qualname__ = name
    setattr(module, name, Watched)


def _install_cryptography(module):
    name = module.__name__
    if name.endswith("ciphers.aead"):
        for cipher in ("AESGCM", "AESCCM", "AESOCB3", "ChaCha20Poly1305"):
            _watch_nonces(module, cipher)
        return
    if name.endswith("asymmetric.rsa"):
        _wrap(module, "generate_private_key", lambda a, k, r: _record(
            "rsa.generate_private_key", "RSA", key_size=r.key_size))
    elif name.endswith("asymmetric.dsa"):
        _wrap(module, "generate_private_key", lambda a, k, r: _record(
            "dsa.generate_private_key", "DSA", key_size=r.key_size))
    elif name.endswith("asymmetric.ec"):
        _wrap(module, "generate_private_key", lambda a, k, r: _record(
            "ec.generate_private_key", "EC", curve=r.curve.name, key_size=r.curve.key_size))
    elif name.endswith("primitives.ciphers.base"):
        original = module.Cipher.__init__

        def init(self, algorithm, mode, *args, **kwargs):
            original(self, algorithm, mode, *args, **kwargs)
            try:
                _record("Cipher", algorithm.name, mode=getattr(mode, "name", None),
                        key_size=getattr(algorithm, "key_size", None))
            except Exception:
                pass

        module.Cipher.__init__ = init


def _install_pycryptodome(module):
    short = module.__name__.split(".")[-1]
    if module.__name__.startswith("Crypto.Hash."):
        _wrap(module, "new", lambda a, k, r: _record(f"{short}.new", short))
    elif module.__name__.startswith("Crypto.Cipher."):
        def observe(args, kwargs, result):
            mode = _argument(args, kwargs, 1, "mode")
            names = {getattr(module, n): n[5:] for n in dir(module) if n.startswith("MODE_")}
            key = _argument(args, kwargs, 0, "key")
            _record(f"{short}.new", short, mode=names.get(mode), key_size=len(key) * 8 if key else None)

        _wrap(module, "new", observe)
    elif module.__name__.startswith("Crypto.PublicKey."):
        _wrap(module, "generate", lambda a, k, r: _record(
            f"{short}.generate", short, key_size=a[0] if a and isinstance(a[0], int) else None))


def _install_jwt(module):
    def encode(args, kwargs, result):
        _record("jwt.encode", "JWT", jwt_algorithm=_argument(args, kwargs, 2, "algorithm", "HS256"))

    def decode(args, kwargs, result):
        options = kwargs.get("options") or {}
        if options.get("verify_signature") is False or kwargs.get("verify") is False:
            _record("jwt.decode", "JWT-unverified")
        else:
            for name in kwargs.get("algorithms") or (args[2] if len(args) > 2 else []):
                _record("jwt.decode", "JWT", jwt_algorithm=name)

    _wrap(module, "encode", encode)
    _wrap(module, "decode", decode)


class _AfterImport:
    """Pose les crochets sur les bibliothèques tierces au moment de leur import."""

    def __init__(self):
        self.busy = set()

    def find_spec(self, name, path=None, target=None):
        if name == "jwt":
            installer = _install_jwt
        elif name.startswith("cryptography.hazmat.primitives."):
            installer = _install_cryptography
        elif name.startswith(("Crypto.Hash.", "Crypto.Cipher.", "Crypto.PublicKey.")) and name.count(".") == 2:
            installer = _install_pycryptodome
        else:
            return None
        if name in self.busy:
            return None
        self.busy.add(name)
        try:
            import importlib.util

            spec = importlib.util.find_spec(name)
        finally:
            self.busy.discard(name)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "exec_module"):
            return spec
        execute = spec.loader.exec_module

        def exec_module(module):
            execute(module)
            try:
                installer(module)
            except Exception:
                pass

        spec.loader.exec_module = exec_module
        return spec


def _chain_next_sitecustomize():
    """Ne pas masquer le sitecustomize du projet ou de l'environnement."""
    import importlib.util
    from importlib.machinery import PathFinder

    paths = [p for p in sys.path if os.path.abspath(p or ".") != _HERE]
    spec = PathFinder.find_spec("sitecustomize", paths)
    if spec is not None and spec.loader is not None:
        spec.loader.exec_module(importlib.util.module_from_spec(spec))


if _OUTPUT:
    _install_stdlib()
    sys.meta_path.insert(0, _AfterImport())
    try:
        _install_line_tracking()
    except Exception:
        pass
_chain_next_sitecustomize()
