"""Analyse statique du code Python : produit des faits cryptographiques."""

from __future__ import annotations

import re
from typing import Callable

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from ..models import Asset
from .pyresolve import UNKNOWN, Resolver, text, walk

_LANGUAGE = Language(tree_sitter_python.language())

PASSWORD_RE = re.compile(r"password|passwd|passphrase|mot_?de_?passe|(^|_)(pwd|mdp)(_|$|s$)", re.I)
SECRET_RE = re.compile(
    r"token|secret|password|passwd|nonce|salt|api_?key|session_?(id|key)|"
    r"(^|_)(otp|key|iv|pin|mdp|pwd)(_|$)",
    re.I,
)

HASHES = {
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha": "SHA-1",
    "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
    "sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512", "shake_128": "SHAKE128", "shake_256": "SHAKE256",
    "shake128": "SHAKE128", "shake256": "SHAKE256",
    "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
}

CURVES = {
    "secp192r1": ("P-192", 192), "secp224r1": ("P-224", 224),
    "secp256r1": ("P-256", 256), "secp384r1": ("P-384", 384),
    "secp521r1": ("P-521", 521), "secp256k1": ("secp256k1", 256),
    "brainpoolp256r1": ("brainpoolP256r1", 256),
    "brainpoolp384r1": ("brainpoolP384r1", 384),
    "brainpoolp512r1": ("brainpoolP512r1", 512),
    "p-192": ("P-192", 192), "p-224": ("P-224", 224), "p-256": ("P-256", 256),
    "p-384": ("P-384", 384), "p-521": ("P-521", 521),
    "p192": ("P-192", 192), "p224": ("P-224", 224), "p256": ("P-256", 256),
    "p384": ("P-384", 384), "p521": ("P-521", 521),
    "prime256v1": ("P-256", 256), "prime192v1": ("P-192", 192),
    "ed25519": ("Ed25519", 255), "curve25519": ("X25519", 255),
}

# Chiffrements « pyca/cryptography » et « PyCryptodome »
PYCA_CIPHERS = {
    "AES": ("AES", None), "AES128": ("AES", 128), "AES256": ("AES", 256),
    "TripleDES": ("3DES", None), "ARC4": ("RC4", None), "RC2": ("RC2", None),
    "Blowfish": ("Blowfish", None), "CAST5": ("CAST5", None), "IDEA": ("IDEA", None),
    "Camellia": ("Camellia", None), "ChaCha20": ("ChaCha20", 256),
}
DOME_CIPHERS = {
    "AES": "AES", "DES": "DES", "DES3": "3DES", "ARC2": "RC2", "ARC4": "RC4",
    "Blowfish": "Blowfish", "CAST": "CAST5", "ChaCha20": "ChaCha20",
    "ChaCha20_Poly1305": "ChaCha20-Poly1305",
}

# Constructeurs de clés pyca : classe -> (algorithme, usage)
PYCA_KEY_CLASSES = {
    "ed25519.Ed25519PrivateKey": ("Ed25519", "signature"),
    "ed448.Ed448PrivateKey": ("Ed448", "signature"),
    "x25519.X25519PrivateKey": ("X25519", "key-establishment"),
    "x448.X448PrivateKey": ("X448", "key-establishment"),
    "mlkem.MLKEM512PrivateKey": ("ML-KEM-512", "key-establishment"),
    "mlkem.MLKEM768PrivateKey": ("ML-KEM-768", "key-establishment"),
    "mlkem.MLKEM1024PrivateKey": ("ML-KEM-1024", "key-establishment"),
    "mlkem.MLKEM768PublicKey": ("ML-KEM-768", "key-establishment"),
    "mlkem.MLKEM1024PublicKey": ("ML-KEM-1024", "key-establishment"),
    "mldsa.MLDSA44PrivateKey": ("ML-DSA-44", "signature"),
    "mldsa.MLDSA65PrivateKey": ("ML-DSA-65", "signature"),
    "mldsa.MLDSA87PrivateKey": ("ML-DSA-87", "signature"),
}
_ASYM = "cryptography.hazmat.primitives.asymmetric."
_CIPHERS = "cryptography.hazmat.primitives.ciphers."
_HASHES = "cryptography.hazmat.primitives.hashes."
_KDF = "cryptography.hazmat.primitives.kdf."

JWT_FAMILIES = {"HS": "HMAC", "RS": "RSA", "PS": "RSA", "ES": "ECDSA"}
JWT_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}

LEGACY_TLS = {
    "PROTOCOL_SSLv2": "SSLv2", "PROTOCOL_SSLv3": "SSLv3",
    "PROTOCOL_TLSv1": "TLSv1.0", "PROTOCOL_TLSv1_1": "TLSv1.1",
    "TLSVersion.SSLv3": "SSLv3", "TLSVersion.TLSv1": "TLSv1.0",
    "TLSVersion.TLSv1_1": "TLSv1.1",
}

# Seuils PBKDF2 (ordre de grandeur OWASP), par fonction de hachage.
PBKDF2_MINIMUM = {"SHA-1": 1_300_000, "SHA-256": 600_000, "SHA-512": 210_000}

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream",
              "Client", "AsyncClient"}

RANDOM_FUNCS = {"random", "randint", "randrange", "choice", "choices", "getrandbits",
                "randbytes", "sample", "shuffle", "uniform"}


class Call:
    """Accès pratique aux arguments d'un appel."""

    def __init__(self, node: Node, fqn: str, resolver: Resolver):
        self.node, self.fqn, self.r = node, fqn, resolver
        self.positional: list[Node] = []
        self.keywords: dict[str, Node] = {}
        self.has_splat = False
        args = node.child_by_field_name("arguments")
        if args is not None and args.type == "argument_list":
            for arg in args.named_children:
                if arg.type == "keyword_argument":
                    self.keywords[text(arg.child_by_field_name("name"))] = arg.child_by_field_name("value")
                elif arg.type in {"list_splat", "dictionary_splat"}:
                    self.has_splat = True
                elif arg.type != "comment":
                    self.positional.append(arg)

    def arg(self, position: int | None, name: str | None = None) -> Node | None:
        if name and name in self.keywords:
            return self.keywords[name]
        if position is not None and position < len(self.positional):
            return self.positional[position]
        return None

    def value(self, position: int | None, name: str | None = None):
        return self.r.value(self.arg(position, name))


class PythonAnalyzer:
    def __init__(self) -> None:
        self._parser = Parser(_LANGUAGE)

    def analyze(self, source: bytes, path: str) -> tuple[list[Asset], bool]:
        """Retourne (actifs, erreur de syntaxe présente)."""
        tree = self._parser.parse(source)
        run = _Run(tree.root_node, source, path)
        run.visit()
        run.mark_hybrids()
        return run.assets, tree.root_node.has_error


class _Run:
    def __init__(self, root: Node, source: bytes, path: str):
        self.root = root
        self.path = path
        self.lines = source.decode("utf-8", "replace").split("\n")
        self.r = Resolver(root)
        self.assets: list[Asset] = []
        self.consumed: set[int] = set()
        self._scope_of_asset: dict[int, int] = {}
        self.handlers = self._build_handlers()

    # ── utilitaires ───────────────────────────────────────────────────────
    def emit(self, node: Node, algorithm: str, **kwargs) -> Asset:
        row = node.start_point[0]
        context = " ".join(self.lines[row].split()) if row < len(self.lines) else ""
        asset = Asset(algorithm=algorithm, path=self.path, line=row + 1, context=context, **kwargs)
        self.assets.append(asset)
        self._scope_of_asset[id(asset)] = id(self.r.scope_of(node))
        return asset

    def consume(self, node: Node | None) -> None:
        if node is not None:
            self.consumed.add(node.id)

    def context_names(self, node: Node) -> list[str]:
        """Noms qui renseignent sur l'intention : fonction, cible, arguments."""
        names = list(self.r.scope_of(node).function_names())
        current = node.parent
        while current is not None and current.type not in {"block", "module", "function_definition"}:
            if current.type == "assignment":
                names.append(text(current.child_by_field_name("left")))
            elif current.type == "keyword_argument":
                names.append(text(current.child_by_field_name("name")))
            current = current.parent
        return names

    def argument_names(self, node: Node) -> list[str]:
        args = node.child_by_field_name("arguments")
        if args is None:
            return []
        return [text(n) for n in walk(args) if n.type == "identifier"]

    def hashed_data_names(self, node: Node) -> list[str]:
        """Identifiants qui sont réellement hachés (arguments et .update())."""
        names = self.argument_names(node)
        parent = node.parent
        # hashlib.md5(x).hexdigest() : les arguments suffisent.
        if parent is not None and parent.type == "assignment":
            target = text(parent.child_by_field_name("left"))
            scope = node.parent
            while scope is not None and scope.type not in {"function_definition", "module"}:
                scope = scope.parent
            if scope is not None and target:
                for other in walk(scope):
                    if other.type != "call":
                        continue
                    if text(other.child_by_field_name("function")) == f"{target}.update":
                        names += self.argument_names(other)
        return names

    def hash_usage(self, node: Node) -> str:
        data = self.hashed_data_names(node)
        # Les noms de fonction seuls suffisent s'ils parlent de hacher un mot de passe.
        functions = self.r.scope_of(node).function_names()
        if any(PASSWORD_RE.search(n) for n in data):
            return "password-hash"
        if any(PASSWORD_RE.search(n) and re.search(r"hash|verify|check|store", n, re.I) for n in functions):
            return "password-hash"
        return "unknown"

    def key_bits(self, node: Node | None, depth: int = 0) -> int | None:
        """Taille en bits d'une clé symétrique, quand son origine est lisible."""
        node = self.r.follow(node)
        if node is None or depth > 4:
            return None
        if node.type == "call":
            fqn = self.r.fqn(node.child_by_field_name("function")) or ""
            call = Call(node, fqn, self.r)
            if fqn in {"os.urandom", "secrets.token_bytes", "Crypto.Random.get_random_bytes"}:
                size = call.value(0, "n" if fqn != "secrets.token_bytes" else "nbytes")
                return size * 8 if type(size) is int else None
            if fqn.endswith(".generate_key") and (".aead." in fqn):
                size = call.value(0, "bit_length")
                return size if type(size) is int else None
            if fqn == "hashlib.sha256":
                return 256
            return None
        value = self.r.value(node)
        if isinstance(value, bytes) and len(value) in {5, 8, 16, 24, 32, 56, 64}:
            return len(value) * 8
        return None

    def hash_name(self, node: Node | None) -> str | None:
        """Nom de hachage depuis "sha256", hashlib.sha256 ou hashes.SHA256()."""
        if node is None:
            return None
        value = self.r.value(node)
        if isinstance(value, str):
            return HASHES.get(value.lower().replace("-", "")) or HASHES.get(value.lower())
        target = self.r.follow(node)
        if target is not None and target.type == "call":
            self.consume(target)
            target = target.child_by_field_name("function")
        fqn = self.r.fqn(target) or ""
        last = fqn.rsplit(".", 1)[-1]
        if fqn.startswith(("hashlib.", _HASHES, "Crypto.Hash.")):
            return HASHES.get(last.lower())
        return None

    # ── parcours ──────────────────────────────────────────────────────────
    def visit(self) -> None:
        for node in walk(self.root):
            if node.id in self.consumed:
                continue
            if node.type == "call":
                self.on_call(node)
            elif node.type == "assignment":
                self.on_assignment(node)
            elif node.type == "attribute":
                self.on_attribute(node)

    def on_call(self, node: Node) -> None:
        function = node.child_by_field_name("function")
        fqn = self.r.fqn(function)
        if fqn is None:
            self.on_unresolved_call(node, function)
            return
        call = Call(node, fqn, self.r)
        for matcher, handler in self.handlers:
            if matcher(fqn):
                handler(call)
                return

    def on_unresolved_call(self, node: Node, function: Node | None) -> None:
        """Méthodes sur des objets : session.get(..., verify=False)."""
        if function is None or function.type != "attribute":
            return
        if text(function.child_by_field_name("attribute")) not in HTTP_VERBS:
            return
        if not self.r.imported_modules & {"requests", "httpx"}:
            return
        call = Call(node, text(function), self.r)
        if call.arg(None, "verify") is not None and call.value(None, "verify") is False:
            self.emit(node, "TLS-unverified", kind="config", usage="unknown",
                      symbol=text(function), confidence="medium")

    def on_assignment(self, node: Node) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None or left.type != "attribute":
            return
        attribute = text(left.child_by_field_name("attribute"))
        if "ssl" not in self.r.imported_modules and not any(
            m.startswith("ssl.") for m in self.r.imported_modules
        ):
            return
        rhs = self.r.fqn(right) or ""
        if attribute == "verify_mode" and rhs == "ssl.CERT_NONE":
            self.consume(right)
            self.emit(node, "TLS-unverified", kind="config", symbol="verify_mode=CERT_NONE")
        elif attribute == "check_hostname" and self.r.value(right) is False:
            self.emit(node, "TLS-unverified", kind="config", symbol="check_hostname=False")
        elif attribute == "maximum_version" and rhs.removeprefix("ssl.") in LEGACY_TLS:
            self.consume(right)
            self.emit(node, LEGACY_TLS[rhs.removeprefix("ssl.")], kind="protocol",
                      symbol="maximum_version")

    def on_attribute(self, node: Node) -> None:
        parent = node.parent
        if parent is not None and parent.type == "attribute":
            return  # seule la chaîne complète est intéressante
        fqn = self.r.fqn(node) or ""
        if fqn.startswith("ssl.") and fqn.removeprefix("ssl.") in LEGACY_TLS:
            # Désactiver une ancienne version (options |= ssl.OP_NO_...) n'est pas concerné.
            if parent is not None and parent.type == "comparison_operator":
                return
            self.emit(node, LEGACY_TLS[fqn.removeprefix("ssl.")], kind="protocol", symbol=fqn)

    # ── table de répartition ──────────────────────────────────────────────
    def _build_handlers(self) -> list[tuple[Callable[[str], bool], Callable[[Call], None]]]:
        def exact(*names):
            return lambda f: f in names

        def prefix(value):
            return lambda f: f.startswith(value)

        return [
            (exact("hashlib.new"), self.h_hashlib_new),
            (exact("hashlib.pbkdf2_hmac"), self.h_pbkdf2_hashlib),
            (exact("hashlib.scrypt"), self.simple("scrypt", "kdf")),
            (prefix("hashlib."), self.h_hash),
            (exact("hmac.new", "hmac.digest", "hmac.HMAC"), self.h_hmac),
            (prefix(_HASHES), self.h_hash),
            (exact(_CIPHERS + "Cipher"), self.h_pyca_cipher),
            (prefix(_CIPHERS + "aead."), self.h_aead),
            (prefix(_CIPHERS + "algorithms."), self.h_pyca_algorithm),
            (prefix("cryptography.hazmat.decrepit.ciphers.algorithms."), self.h_pyca_algorithm),
            (prefix(_CIPHERS + "modes."), self.h_bare_mode),
            (prefix(_KDF), self.h_pyca_kdf),
            (exact("cryptography.hazmat.primitives.hmac.HMAC"), self.h_pyca_hmac),
            (prefix(_ASYM), self.h_pyca_asymmetric),
            (exact("cryptography.fernet.Fernet", "cryptography.fernet.Fernet.generate_key"), self.h_fernet),
            (prefix("Crypto.Hash."), self.h_dome_hash),
            (prefix("Crypto.Cipher."), self.h_dome_cipher),
            (prefix("Crypto.PublicKey."), self.h_dome_pubkey),
            (exact("Crypto.Protocol.KDF.PBKDF2"), self.h_dome_pbkdf2),
            (exact("Crypto.Protocol.KDF.scrypt"), self.simple("scrypt", "kdf")),
            (exact("jwt.encode"), self.h_jwt_encode),
            (exact("jwt.decode"), self.h_jwt_decode),
            (exact("bcrypt.hashpw", "bcrypt.checkpw", "bcrypt.kdf"), self.simple("bcrypt", "password-hash")),
            (exact("argon2.PasswordHasher", "argon2.low_level.hash_secret",
                   "argon2.low_level.hash_secret_raw"), self.simple("Argon2id", "password-hash")),
            (exact("ssl._create_unverified_context"), self.h_unverified_context),
            (exact("ssl.SSLContext", "ssl.wrap_socket"), self.h_ssl_context),
            (lambda f: f.startswith(("requests.", "httpx.")), self.h_http),
            (prefix("random."), self.h_random),
        ]

    def simple(self, algorithm: str, usage: str):
        def handler(call: Call) -> None:
            self.emit(call.node, algorithm, usage=usage, symbol=call.fqn)

        return handler

    # ── hachage, MAC, KDF ─────────────────────────────────────────────────
    def h_hash(self, call: Call) -> None:
        name = HASHES.get(call.fqn.rsplit(".", 1)[-1].lower())
        if name:
            self._emit_hash(call, name)

    def _emit_hash(self, call: Call, name: str) -> None:
        security = call.arg(None, "usedforsecurity")
        if security is not None and call.r.value(security) is False:
            usage = "non-security"
        else:
            usage = self.hash_usage(call.node) if self._padding_parent(call.node) is None else "padding"
        parent = call.node.parent.parent if call.node.parent is not None else None
        if usage == "unknown" and parent is not None and parent.type == "call":
            if self.r.fqn(parent.child_by_field_name("function")) == _ASYM + "ec.ECDSA":
                usage = "signature"
        confidence = "medium" if usage == "password-hash" else "high"
        self.emit(call.node, name, usage=usage, symbol=call.fqn, confidence=confidence)

    def _padding_parent(self, node: Node) -> str | None:
        current = node.parent
        while current is not None and current.type not in {"block", "module"}:
            if current.type == "call":
                fqn = self.r.fqn(current.child_by_field_name("function")) or ""
                if fqn.startswith(_ASYM + "padding.") and fqn.rsplit(".", 1)[-1] in {"OAEP", "MGF1"}:
                    return fqn
            current = current.parent
        return None

    def h_hashlib_new(self, call: Call) -> None:
        value = call.value(0, "name")
        name = HASHES.get(value.lower().replace("-", "")) if isinstance(value, str) else None
        if name is None and isinstance(value, str):
            name = HASHES.get(value.lower())
        if name:
            self._emit_hash(call, name)
        else:
            self.emit(call.node, "unknown", symbol=call.fqn, confidence="low", flags={"unresolved"})

    def h_hmac(self, call: Call) -> None:
        digest = call.arg(2, "digestmod") if call.fqn != "hmac.digest" else call.arg(2, "digest")
        name = self.hash_name(digest)
        self.consume(digest)
        if name:
            self.emit(call.node, f"HMAC-{name}", usage="mac", symbol=call.fqn)
        else:
            self.emit(call.node, "HMAC", usage="mac", symbol=call.fqn, confidence="low",
                      flags={"unresolved"})

    def h_pyca_hmac(self, call: Call) -> None:
        name = self.hash_name(call.arg(1, "algorithm"))
        if name:
            self.emit(call.node, f"HMAC-{name}", usage="mac", symbol=call.fqn)
        else:
            self.emit(call.node, "HMAC", usage="mac", symbol=call.fqn, confidence="low",
                      flags={"unresolved"})

    def _pbkdf2(self, call: Call, digest: str | None, iterations) -> None:
        flags: set[str] = set()
        if type(iterations) is int:
            minimum = PBKDF2_MINIMUM.get(digest or "SHA-256", 600_000)
            if iterations < minimum:
                flags.add("low-iterations")
        else:
            flags.add("unknown-iterations")
        extra = {"hash": digest or "inconnu"}
        if type(iterations) is int:
            extra["iterations"] = iterations
        self.emit(call.node, "PBKDF2", usage="kdf", symbol=call.fqn, flags=flags, extra=extra)

    def h_pbkdf2_hashlib(self, call: Call) -> None:
        digest = self.hash_name(call.arg(0, "hash_name"))
        self._pbkdf2(call, digest, call.value(3, "iterations"))

    def h_dome_pbkdf2(self, call: Call) -> None:
        module = call.arg(None, "hmac_hash_module")
        digest = self.hash_name(module) if module is not None else "SHA-1"
        count = call.value(3, "count") if call.arg(3, "count") is not None else 1000
        self.consume(module)
        self._pbkdf2(call, digest, count)

    def h_pyca_kdf(self, call: Call) -> None:
        name = call.fqn.rsplit(".", 1)[-1]
        if name == "PBKDF2HMAC":
            digest = self.hash_name(call.arg(0, "algorithm"))
            self._pbkdf2(call, digest, call.value(3, "iterations"))
        elif name in {"Scrypt", "Argon2id"}:
            algorithm = "scrypt" if name == "Scrypt" else "Argon2id"
            self.emit(call.node, algorithm, usage="kdf", symbol=call.fqn)
        elif name.startswith("HKDF"):
            digest = self.hash_name(call.arg(0, "algorithm"))
            self.emit(call.node, "HKDF", usage="kdf", symbol=call.fqn,
                      extra={"hash": digest or "inconnu"})

    # ── chiffrement symétrique ────────────────────────────────────────────
    def _pyca_algorithm_info(self, node: Node | None) -> tuple[str, int | None] | None:
        node = self.r.follow(node)
        if node is None or node.type != "call":
            return None
        fqn = self.r.fqn(node.child_by_field_name("function")) or ""
        info = PYCA_CIPHERS.get(fqn.rsplit(".", 1)[-1])
        if info is None or ".algorithms." not in fqn:
            return None
        self.consume(node)
        name, size = info
        if name == "AES" and size is None:
            size = self.key_bits(Call(node, fqn, self.r).arg(0, "key"))
        return name, size

    def _pyca_mode(self, node: Node | None) -> str | None:
        node = self.r.follow(node)
        if node is None or node.type != "call":
            return None
        fqn = self.r.fqn(node.child_by_field_name("function")) or ""
        if ".modes." not in fqn:
            return None
        self.consume(node)
        return fqn.rsplit(".", 1)[-1]

    def h_pyca_cipher(self, call: Call) -> None:
        info = self._pyca_algorithm_info(call.arg(0, "algorithm"))
        mode = self._pyca_mode(call.arg(1, "mode"))
        if info is None:
            if mode:
                self.emit(call.node, "unknown", mode=mode, usage="encryption",
                          symbol=call.fqn, confidence="low")
            return
        name, size = info
        self.emit(call.node, name, key_size=size, mode=mode, usage="encryption", symbol=call.fqn)

    def h_pyca_algorithm(self, call: Call) -> None:
        # Algorithme instancié hors d'un Cipher(...) visible. S'il est ensuite
        # passé à Cipher via une variable, h_pyca_cipher le traitera.
        if self._used_by_cipher(call.node):
            return
        info = PYCA_CIPHERS.get(call.fqn.rsplit(".", 1)[-1])
        if info:
            name, size = info
            if name == "AES" and size is None:
                size = self.key_bits(call.arg(0, "key"))
            self.emit(call.node, name, key_size=size, usage="encryption", symbol=call.fqn)

    def _used_by_cipher(self, node: Node) -> bool:
        parent = node.parent
        if parent is None or parent.type != "assignment":
            return False
        target = text(parent.child_by_field_name("left"))
        for other in walk(self.root):
            if other.type == "call" and self.r.fqn(other.child_by_field_name("function")) == _CIPHERS + "Cipher":
                call = Call(other, "", self.r)
                if any(text(a) == target for a in (call.arg(0, "algorithm"), call.arg(1, "mode")) if a):
                    return True
        return False

    def h_bare_mode(self, call: Call) -> None:
        mode = call.fqn.rsplit(".", 1)[-1]
        if mode == "ECB" and not self._used_by_cipher(call.node):
            self.emit(call.node, "unknown", mode="ECB", usage="encryption", symbol=call.fqn)

    def h_aead(self, call: Call) -> None:
        parts = call.fqn.removeprefix(_CIPHERS + "aead.").split(".")
        cls = parts[0]
        if len(parts) > 1 and parts[1] != "generate_key":
            return
        if cls == "ChaCha20Poly1305":
            if len(parts) == 1:
                self.emit(call.node, "ChaCha20-Poly1305", usage="encryption", symbol=call.fqn)
            return
        modes = {"AESGCM": "GCM", "AESCCM": "CCM", "AESGCMSIV": "GCM-SIV",
                 "AESSIV": "SIV", "AESOCB3": "OCB"}
        if cls not in modes or len(parts) > 1:
            return
        size = self.key_bits(call.arg(0, "key"))
        self.emit(call.node, "AES", key_size=size, mode=modes[cls], usage="encryption", symbol=call.fqn)

    def h_fernet(self, call: Call) -> None:
        if call.fqn.endswith("Fernet"):
            self.emit(call.node, "Fernet", usage="encryption", symbol=call.fqn)

    # ── asymétrique pyca ──────────────────────────────────────────────────
    def _curve(self, node: Node | None) -> tuple[str | None, int | None]:
        node = self.r.follow(node)
        if node is None:
            return None, None
        if node.type == "call":
            self.consume(node)
            node = node.child_by_field_name("function")
        value = self.r.value(node)
        if isinstance(value, str):
            return CURVES.get(value.lower(), (value, None))
        fqn = self.r.fqn(node) or ""
        return CURVES.get(fqn.rsplit(".", 1)[-1].lower(), (None, None))

    def h_pyca_asymmetric(self, call: Call) -> None:
        tail = call.fqn.removeprefix(_ASYM)
        module, _, rest = tail.partition(".")
        if module in {"rsa", "dsa"} and rest == "generate_private_key":
            position = 1 if module == "rsa" else 0
            size = call.value(position, "key_size")
            self._key(call, module.upper(), size, self._rsa_usage(call.node) if module == "rsa" else "signature")
        elif module == "dh" and rest == "generate_parameters":
            self._key(call, "DH", call.value(1, "key_size"), "key-establishment")
        elif module == "ec" and rest in {"generate_private_key", "derive_private_key"}:
            position = 0 if rest == "generate_private_key" else 1
            curve, bits = self._curve(call.arg(position, "curve"))
            usage = self._ec_usage(call.node)
            algorithm = {"signature": "ECDSA", "key-establishment": "ECDH"}.get(usage, "EC")
            self.emit(call.node, algorithm, curve=curve, key_size=bits, usage=usage, symbol=call.fqn,
                      confidence="high" if usage != "unknown" else "medium")
        elif module == "ec" and rest in {"ECDSA", "ECDH"}:
            if rest == "ECDSA":
                self.emit(call.node, "ECDSA", usage="signature", symbol=call.fqn)
            else:
                self.emit(call.node, "ECDH", usage="key-establishment", symbol=call.fqn)
        elif module == "padding" and rest == "PKCS1v15":
            if self._is_encryption_padding(call.node):
                self.emit(call.node, "RSA", usage="encryption", symbol=call.fqn,
                          flags={"pkcs1v15-encryption"})
        else:
            parts = tail.split(".")
            if len(parts) == 3 and parts[2] in {"generate", "from_private_bytes", "from_seed_bytes",
                                                "from_public_bytes"}:
                info = PYCA_KEY_CLASSES.get(f"{parts[0]}.{parts[1]}")
                if info:
                    self.emit(call.node, info[0], usage=info[1], symbol=call.fqn)

    def _key(self, call: Call, algorithm: str, size, usage: str) -> None:
        known = type(size) is int
        self.emit(call.node, algorithm, key_size=size if known else None, usage=usage,
                  symbol=call.fqn, confidence="high" if known else "low",
                  flags=set() if known else {"unresolved"})

    def _method_uses(self, node: Node) -> set[str]:
        """Méthodes appelées, dans la même portée, sur la clé affectée par `node`."""
        parent = node.parent
        if parent is None or parent.type != "assignment":
            return set()
        target = text(parent.child_by_field_name("left"))
        scope = parent
        while scope.parent is not None and scope.type != "function_definition":
            scope = scope.parent
        aliases = {target, f"{target}.public_key()"}
        methods: set[str] = set()
        for other in walk(scope):
            if other.type == "assignment":
                right = text(other.child_by_field_name("right"))
                if right == f"{target}.public_key()":
                    aliases.add(text(other.child_by_field_name("left")))
        for other in walk(scope):
            if other.type != "call":
                continue
            function = other.child_by_field_name("function")
            if function is not None and function.type == "attribute":
                if text(function.child_by_field_name("object")) in aliases:
                    methods.add(text(function.child_by_field_name("attribute")))
        return methods

    def _rsa_usage(self, node: Node) -> str:
        methods = self._method_uses(node)
        if methods & {"sign", "verify"}:
            return "signature"
        if methods & {"encrypt", "decrypt"}:
            return "encryption"
        return "unknown"

    def _ec_usage(self, node: Node) -> str:
        methods = self._method_uses(node)
        if "exchange" in methods:
            return "key-establishment"
        if methods & {"sign", "verify"}:
            return "signature"
        return "unknown"

    def _is_encryption_padding(self, node: Node) -> bool:
        current = node.parent
        while current is not None and current.type not in {"block", "module"}:
            if current.type == "call":
                function = text(current.child_by_field_name("function"))
                if function.endswith((".encrypt", ".decrypt")):
                    return True
            current = current.parent
        return False

    # ── PyCryptodome ──────────────────────────────────────────────────────
    def h_dome_hash(self, call: Call) -> None:
        parts = call.fqn.removeprefix("Crypto.Hash.").split(".")
        if len(parts) != 2 or parts[1] != "new":
            return
        if parts[0] == "HMAC":
            digest = call.arg(2, "digestmod")
            name = self.hash_name(digest) if digest is not None else "MD5"
            self.consume(digest)
            if name:
                self.emit(call.node, f"HMAC-{name}", usage="mac", symbol=call.fqn)
            else:
                self.emit(call.node, "HMAC", usage="mac", symbol=call.fqn, confidence="low",
                          flags={"unresolved"})
            return
        name = HASHES.get(parts[0].lower())
        if name:
            self._emit_hash(call, name)

    def h_dome_cipher(self, call: Call) -> None:
        parts = call.fqn.removeprefix("Crypto.Cipher.").split(".")
        if len(parts) != 2 or parts[1] != "new":
            return
        if parts[0] in {"PKCS1_v1_5"}:
            self.emit(call.node, "RSA", usage="encryption", symbol=call.fqn,
                      flags={"pkcs1v15-encryption"})
            return
        if parts[0] == "PKCS1_OAEP":
            self.emit(call.node, "RSA", usage="encryption", symbol=call.fqn)
            return
        algorithm = DOME_CIPHERS.get(parts[0])
        if algorithm is None:
            return
        mode = None
        mode_node = call.arg(1, "mode")
        if mode_node is not None and algorithm not in {"ChaCha20", "ChaCha20-Poly1305", "RC4"}:
            self.consume(mode_node)
            fqn = self.r.fqn(self.r.follow(mode_node)) or ""
            if ".MODE_" in fqn:
                mode = fqn.rsplit("MODE_", 1)[-1].replace("_", "-")
        size = self.key_bits(call.arg(0, "key")) if algorithm == "AES" else None
        self.emit(call.node, algorithm, key_size=size, mode=mode, usage="encryption", symbol=call.fqn)

    def h_dome_pubkey(self, call: Call) -> None:
        parts = call.fqn.removeprefix("Crypto.PublicKey.").split(".")
        if len(parts) != 2 or parts[1] != "generate":
            return
        if parts[0] in {"RSA", "DSA"}:
            self._key(call, parts[0], call.value(0, "bits"),
                      "signature" if parts[0] == "DSA" else "unknown")
        elif parts[0] == "ECC":
            value = call.value(None, "curve")
            curve, bits = CURVES.get(value.lower(), (value, None)) if isinstance(value, str) else (None, None)
            if curve in {"Ed25519", "X25519"}:
                usage = "signature" if curve == "Ed25519" else "key-establishment"
                self.emit(call.node, curve, usage=usage, symbol=call.fqn)
            else:
                self.emit(call.node, "EC", curve=curve, key_size=bits, symbol=call.fqn, confidence="medium")

    # ── JWT ───────────────────────────────────────────────────────────────
    def _jwt_algorithm(self, call: Call, name: str, operation: str) -> None:
        upper = name.upper()
        if upper == "NONE":
            self.emit(call.node, "JWT-none", usage="signature", symbol=operation)
            return
        if upper == "EDDSA":
            self.emit(call.node, "Ed25519", usage="signature", symbol=operation, confidence="medium")
            return
        family = JWT_FAMILIES.get(upper[:2])
        if family == "HMAC":
            self.emit(call.node, f"HMAC-SHA-{upper[2:]}", usage="mac", symbol=operation)
        elif family:
            self.emit(call.node, family, usage="signature", symbol=operation,
                      curve=JWT_CURVES.get(upper), extra={"jwt": upper})
        elif upper.startswith("ML-DSA-"):
            self.emit(call.node, upper, usage="signature", symbol=operation)
        else:
            self.emit(call.node, "unknown", usage="signature", symbol=operation,
                      confidence="low", flags={"unresolved"})

    def h_jwt_encode(self, call: Call) -> None:
        node = call.arg(2, "algorithm")
        if node is None:
            self.emit(call.node, "HMAC-SHA-256", usage="mac", symbol=call.fqn, confidence="medium")
            return
        value = call.r.value(node)
        if isinstance(value, str):
            self._jwt_algorithm(call, value, call.fqn)
        elif value is None:
            self.emit(call.node, "JWT-none", usage="signature", symbol=call.fqn, confidence="medium")
        else:
            self.emit(call.node, "unknown", usage="signature", symbol=call.fqn, confidence="low",
                      flags={"unresolved"})

    def h_jwt_decode(self, call: Call) -> None:
        options = call.value(None, "options")
        disabled = (
            isinstance(options, dict) and options.get("verify_signature") is False
        ) or (call.arg(None, "verify") is not None and call.value(None, "verify") is False)
        if disabled:
            self.emit(call.node, "JWT-unverified", usage="signature", symbol=call.fqn)
            return
        algorithms = call.value(2, "algorithms")
        if isinstance(algorithms, str):
            algorithms = [algorithms]
        if isinstance(algorithms, list) and algorithms:
            for name in algorithms:
                if isinstance(name, str):
                    self._jwt_algorithm(call, name, call.fqn)
        else:
            self.emit(call.node, "unknown", usage="signature", symbol=call.fqn, confidence="low",
                      flags={"unresolved"})

    # ── TLS, HTTP, aléa ───────────────────────────────────────────────────
    def h_unverified_context(self, call: Call) -> None:
        self.emit(call.node, "TLS-unverified", kind="config", symbol=call.fqn)

    def h_ssl_context(self, call: Call) -> None:
        cert_reqs = call.arg(None, "cert_reqs")
        if cert_reqs is not None and call.r.fqn(cert_reqs) == "ssl.CERT_NONE":
            self.consume(cert_reqs)
            self.emit(call.node, "TLS-unverified", kind="config", symbol=call.fqn)

    def h_http(self, call: Call) -> None:
        if call.fqn.rsplit(".", 1)[-1] not in HTTP_VERBS:
            return
        if call.arg(None, "verify") is not None and call.value(None, "verify") is False:
            self.emit(call.node, "TLS-unverified", kind="config", symbol=call.fqn)

    def h_random(self, call: Call) -> None:
        name = call.fqn.removeprefix("random.")
        if name not in RANDOM_FUNCS:
            return
        if any(SECRET_RE.search(n) for n in self.context_names(call.node) if n):
            self.emit(call.node, "insecure-random", usage="random", symbol=call.fqn, confidence="medium")

    # ── schémas hybrides ──────────────────────────────────────────────────
    def mark_hybrids(self) -> None:
        """Un composant classique associé à un composant PQC dans la même fonction.

        C'est une heuristique : elle ne prouve pas que les secrets sont combinés.
        """
        pairs = [
            ({"X25519", "X448", "ECDH"}, "ML-KEM-"),
            ({"Ed25519", "Ed448", "ECDSA", "RSA"}, "ML-DSA-"),
        ]
        by_scope: dict[int, list[Asset]] = {}
        for asset in self.assets:
            by_scope.setdefault(self._scope_of_asset[id(asset)], []).append(asset)
        module_scope = id(self.r.module)
        for scope, group in by_scope.items():
            if scope == module_scope:
                continue
            for classical, pqc_prefix in pairs:
                if not any(a.algorithm.startswith(pqc_prefix) for a in group):
                    continue
                for asset in group:
                    weak_size = asset.algorithm == "RSA" and (asset.key_size or 0) < 2048
                    if asset.algorithm in classical and not weak_size:
                        asset.flags.add("hybrid")
                        asset.confidence = "medium"
