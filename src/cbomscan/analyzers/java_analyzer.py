"""Analyse statique Java : API JCA/JCE et quelques bibliothèques courantes."""

from __future__ import annotations

from bisect import bisect_right
from typing import Any

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from ..models import Analysis
from ..project import ModuleFacts, Project
from .common import (
    KDF_IMPLEMENTATION_RE,
    PASSWORD_RE,
    SECRET_RE,
    Binding,
    Collector,
    Scope,
    SourceTree,
    hash_name,
)
from .pyresolve import MAX_DEPTH, UNKNOWN, TreeTooDeep, text, walk

_LANGUAGE = Language(tree_sitter_java.language())

# Nom simple -> paquet attendu. Sans import correspondant, c'est une classe du projet.
KNOWN_CLASSES = {
    "MessageDigest": "java.security", "KeyPairGenerator": "java.security", "Signature": "java.security",
    "SecureRandom": "java.security", "Cipher": "javax.crypto", "KeyGenerator": "javax.crypto",
    "Mac": "javax.crypto", "KeyAgreement": "javax.crypto", "SecretKeyFactory": "javax.crypto",
    "SecretKeySpec": "javax.crypto.spec", "PBEKeySpec": "javax.crypto.spec",
    "ECGenParameterSpec": "java.security.spec", "SSLContext": "javax.net.ssl",
    "X509TrustManager": "javax.net.ssl", "Random": "java.util",
    "DigestUtils": "org.apache.commons.codec.digest", "Hashing": "com.google.common.hash",
    "NoopHostnameVerifier": "org.apache.http.conn.ssl",
}
UNSUPPORTED_PACKAGES = ("org.bouncycastle.crypto", "org.bouncycastle.pqc", "com.nimbusds", "io.jsonwebtoken",
                        "com.auth0.jwt", "org.jasypt", "com.google.crypto.tink", "org.springframework.security.crypto")
MAX_WRAPPER_DEPTH = 5
CURVES = {"secp192r1": ("P-192", 192), "secp224r1": ("P-224", 224), "secp256r1": ("P-256", 256),
          "secp384r1": ("P-384", 384), "secp521r1": ("P-521", 521), "secp256k1": ("secp256k1", 256)}
PROTOCOLS = {"SSL": "SSLv3", "SSLv3": "SSLv3", "SSLv2": "SSLv2", "TLSv1": "TLSv1.0", "TLSv1.1": "TLSv1.1",
             "TLSv1.2": "TLSv1.2", "TLSv1.3": "TLSv1.3"}
KEY_ALGORITHMS = {"RSA": ("RSA", "unknown"), "RSASSA-PSS": ("RSA", "signature"), "DSA": ("DSA", "signature"),
                  "DH": ("DH", "key-establishment"), "DIFFIEHELLMAN": ("DH", "key-establishment"),
                  "EC": ("EC", "unknown"), "ED25519": ("Ed25519", "signature"), "ED448": ("Ed448", "signature"),
                  "EDDSA": ("Ed25519", "signature"), "X25519": ("X25519", "key-establishment"),
                  "X448": ("X448", "key-establishment"), "XDH": ("X25519", "key-establishment"),
                  "ECDH": ("ECDH", "key-establishment"), "ML-KEM-512": ("ML-KEM-512", "key-establishment"),
                  "ML-KEM-768": ("ML-KEM-768", "key-establishment"), "ML-KEM": ("ML-KEM-768", "key-establishment"),
                  "ML-KEM-1024": ("ML-KEM-1024", "key-establishment"), "ML-DSA-44": ("ML-DSA-44", "signature"),
                  "ML-DSA-65": ("ML-DSA-65", "signature"), "ML-DSA": ("ML-DSA-65", "signature"),
                  "ML-DSA-87": ("ML-DSA-87", "signature")}
CIPHERS = {"AES": "AES", "DES": "DES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "RC2": "RC2", "RC4": "RC4",
           "ARCFOUR": "RC4", "BLOWFISH": "Blowfish", "CHACHA20": "ChaCha20",
           "CHACHA20-POLY1305": "ChaCha20-Poly1305", "SM4": "SM4"}

_SCOPES = frozenset({"class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
                     "method_declaration", "constructor_declaration", "lambda_expression"})


class _Tree(SourceTree):
    scope_types = _SCOPES

    def __init__(self, root: Node, project: Project | None = None):
        self.project = project
        self.imports: dict[str, str] = {}
        self.wildcards: set[str] = set()
        self.local_classes: set[str] = set()
        self.package = ""
        self.imported: set[str] = set()
        super().__init__(root)

    def declare(self, node: Node, scope: Scope, inner: Scope) -> None:
        kind = node.type
        if kind == "package_declaration":
            names = [c for c in node.named_children if c.type in {"scoped_identifier", "identifier"}]
            self.package = text(names[0]) if names else ""
        elif kind == "import_declaration":
            names = [c for c in node.named_children if c.type in {"scoped_identifier", "identifier"}]
            if not names:
                return
            full = text(names[0])
            self.imported.add(full)
            if any(c.type == "asterisk" for c in node.named_children):
                self.wildcards.add(full)
            else:
                self.imports[full.rsplit(".", 1)[-1]] = full
        elif kind in {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}:
            self.local_classes.add(text(node.child_by_field_name("name")))
        elif kind in {"local_variable_declaration", "field_declaration"}:
            for declarator in node.children_by_field_name("declarator"):
                name, value = declarator.child_by_field_name("name"), declarator.child_by_field_name("value")
                scope.bind(text(name), Binding("value", node=value) if value is not None else Binding("other"))
        elif kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                scope.bind(text(left), Binding("value", node=right))
        elif kind == "formal_parameter":
            scope.bind(text(node.child_by_field_name("name")), Binding("other"))

    def project_constant(self, class_name: str, constant: str) -> Any:
        if self.project is None:
            return UNKNOWN
        value = self.project.java_constant(class_name, constant)
        return UNKNOWN if value is None else value

    def class_name(self, node: Node | None) -> str | None:
        """Nom simple, seulement si la référence désigne bien la classe de la bibliothèque."""
        if node is None:
            return None
        if node.type in {"scoped_identifier", "scoped_type_identifier", "field_access"}:
            full = text(node)
            simple = full.rsplit(".", 1)[-1]
            return simple if KNOWN_CLASSES.get(simple) == full.rsplit(".", 1)[0] else None
        if node.type not in {"identifier", "type_identifier"}:
            return None
        simple = text(node)
        package = KNOWN_CLASSES.get(simple)
        if package is None or simple in self.local_classes or self.scope_of(node).lookup(simple) is not None:
            return None
        if simple in self.imports:
            return simple if self.imports[simple] == f"{package}.{simple}" else None
        # Importé par « * », ou visible parce que le fichier appartient au même paquet.
        return simple if package in self.wildcards or package == self.package else None

    def value(self, node: Node | None, depth: int = 0) -> Any:
        if node is None or depth > MAX_DEPTH:
            return UNKNOWN
        kind = node.type
        if kind == "string_literal":
            return "".join(text(c) for c in node.named_children if c.type == "string_fragment")
        if kind == "decimal_integer_literal":
            try:
                return int(text(node).replace("_", "").rstrip("lL"))
            except ValueError:
                return UNKNOWN
        if kind in {"true", "false"}:
            return kind == "true"
        if kind == "parenthesized_expression" and node.named_children:
            return self.value(node.named_children[0], depth + 1)
        if kind == "binary_expression":
            left = self.value(node.child_by_field_name("left"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            operator = text(node.child_by_field_name("operator"))
            if isinstance(left, str) and isinstance(right, str) and operator == "+":
                return left + right if len(left) + len(right) < 200 else UNKNOWN
            if type(left) is int and type(right) is int and operator == "*" and abs(left) < 2**31 > abs(right):
                return left * right
            return UNKNOWN
        if kind == "identifier":
            binding = self.scope_of(node).lookup(text(node))
            if binding is not None and binding.kind == "value":
                return self.value(binding.node, depth + 1)
            imported = self.imports.get(text(node), "")  # import static paquet.Classe.CONSTANTE
            if binding is None and imported.count(".") >= 1:
                return self.project_constant(imported.rsplit(".", 2)[-2], text(node))
        if kind == "field_access":  # this.ALGORITHM, Classe.ALGORITHM ou autre fichier
            field = node.child_by_field_name("field")
            owner = node.child_by_field_name("object")
            if field is not None and owner is not None:
                name = text(owner).rsplit(".", 1)[-1]
                if name == "this" or name in self.local_classes:
                    binding = self.scope_of(node).lookup(text(field))
                    if binding is not None and binding.kind == "value":
                        return self.value(binding.node, depth + 1)
                else:
                    return self.project_constant(name, text(field))
        return UNKNOWN


class _MethodIndex:
    def __init__(self) -> None:
        self.calls: dict[str, list[Node]] = {}  # "variable.méthode" -> appels, dans l'ordre du code
        self.password_receivers: set[str] = set()
        self.key_specs: list[Node] = []


def _first_after(nodes: list[Node], node: Node) -> Node | None:
    position = bisect_right(nodes, node.start_byte, key=lambda n: n.start_byte)
    return nodes[position] if position < len(nodes) else None


def module_facts(data: bytes, relative: str) -> ModuleFacts:
    """Champs `static final` d'une classe."""
    facts = ModuleFacts()
    try:
        tree = _Tree(Parser(_LANGUAGE).parse(data).root_node)
    except TreeTooDeep:
        return facts
    for node in tree.nodes:
        if node.type != "field_declaration":
            continue
        modifiers = next((text(c) for c in node.named_children if c.type == "modifiers"), "")
        if "static" not in modifiers or "final" not in modifiers:
            continue
        for declarator in node.children_by_field_name("declarator"):
            value = tree.value(declarator.child_by_field_name("value"))
            if value is not UNKNOWN:
                facts.constants[text(declarator.child_by_field_name("name"))] = value
    return facts


class JavaAnalyzer:
    def __init__(self) -> None:
        self._parser = Parser(_LANGUAGE)

    def inspect(self, source: bytes, path: str, project: Project | None = None) -> Analysis:
        root = self._parser.parse(source).root_node
        try:
            tree = _Tree(root, project)
        except TreeTooDeep:
            return Analysis([], True)
        run = _Run(tree, Collector(source, path))
        run.visit()
        return Analysis(run.out.assets, root.has_error, run.out.blind_spots)


class _Run:
    def __init__(self, tree: _Tree, out: Collector):
        self.t = tree
        self.out = out
        self._methods: dict[int, _MethodIndex] = {}
        # (méthode, nombre d'arguments) -> (position de l'algorithme, classe JCA)
        self.wrappers: dict[tuple[str, int], tuple[int, str]] = {}

    def visit(self) -> None:
        self.wrappers = self.find_wrappers()
        for node in self.t.nodes:
            if node.type == "method_invocation":
                self.on_invocation(node)
            elif node.type == "object_creation_expression":
                self.on_creation(node)
            elif node.type == "method_declaration":
                self.on_method(node)
            elif node.type == "field_access":
                self.on_field(node)
        for package in sorted(self.t.imported):
            for unsupported in UNSUPPORTED_PACKAGES:
                if self.t.package == unsupported or self.t.package.startswith(unsupported + "."):
                    continue  # la bibliothèque elle-même : ses imports internes ne disent rien
                if package == unsupported or package.startswith(unsupported + "."):
                    self.out.blind(None, f"bibliothèque non analysée : {unsupported}")
                    break

    def arguments(self, node: Node) -> list[Node]:
        arguments = node.child_by_field_name("arguments")
        return [a for a in arguments.named_children if "comment" not in a.type] if arguments is not None else []

    # ── méthodes locales qui reçoivent le nom de l'algorithme ─────────────
    def find_wrappers(self) -> dict[tuple[str, int], tuple[int, str]]:
        """`getDigest(String a) { … MessageDigest.getInstance(a) … }` : l'algorithme est chez l'appelant.

        La méthode peut aussi le transmettre à une autre méthode de ce genre.
        """
        candidates: list[tuple[tuple[str, int], dict[str, int], list[Node]]] = []
        for method in self.t.nodes:
            if method.type != "method_declaration":
                continue
            parameters = method.child_by_field_name("parameters")
            body = method.child_by_field_name("body")
            if parameters is None or body is None:
                continue
            formals = [p for p in parameters.named_children if p.type == "formal_parameter"]
            strings = {text(p.child_by_field_name("name")): position for position, p in enumerate(formals)
                       if text(p.child_by_field_name("type")) == "String"}
            if strings:
                calls = [n for n in walk(body) if n.type == "method_invocation"]
                candidates.append(((text(method.child_by_field_name("name")), len(formals)), strings, calls))

        found: dict[tuple[str, int], tuple[int, str]] = {}
        for _ in range(MAX_WRAPPER_DEPTH):
            added = False
            for key, strings, calls in candidates:
                for node in calls if key not in found else []:
                    target = self.forwards_to(node, found)
                    if target is None:
                        continue
                    argument, cls = target
                    if argument.type == "identifier" and text(argument) in strings:
                        found[key] = (strings[text(argument)], cls)
                        added = True
                        break
            if not added:
                break
        return found

    def forwards_to(self, node: Node, found: dict[tuple[str, int], tuple[int, str]]) -> tuple[Node, str] | None:
        """(argument qui porte l'algorithme, classe JCA) si cet appel le consomme."""
        name = text(node.child_by_field_name("name"))
        owner = node.child_by_field_name("object")
        args = self.arguments(node)
        cls = self.t.class_name(owner)
        if name == "getInstance" and cls is not None and args:
            return args[0], cls
        known = found.get((name, len(args)))
        return (args[known[0]], known[1]) if known and self.is_own_method(owner) else None

    def is_own_method(self, owner: Node | None) -> bool:
        return owner is None or owner.type == "this" or text(owner) in self.t.local_classes

    def through_wrapper(self, node: Node, name: str, owner: Node | None, args: list[Node]) -> None:
        wrapper = self.wrappers.get((name, len(args)))
        if wrapper is None or not self.is_own_method(owner):
            return
        position, cls = wrapper
        # Sans valeur connue, la méthode elle-même est déjà signalée comme non résolue.
        if isinstance(self.t.value(args[position]), str):
            self.get_instance(node, cls, [args[position]])

    # ── index par méthode, construit une seule fois ───────────────────────
    def method_scope(self, node: Node) -> Node:
        current: Node = node
        while current.type not in {"method_declaration", "constructor_declaration", "program"}:
            parent = self.t.parent(current)
            if parent is None:
                break
            current = parent
        return current

    def method_index(self, scope: Node) -> _MethodIndex:
        """Sans index, chaque détection relisait toute la méthode : coût quadratique."""
        index = self._methods.get(scope.id)
        if index is not None:
            return index
        index = self._methods[scope.id] = _MethodIndex()
        for other in walk(scope):
            if other.type == "method_invocation":
                owner = other.child_by_field_name("object")
                if owner is None:
                    continue
                method = text(other.child_by_field_name("name"))
                index.calls.setdefault(f"{text(owner)}.{method}", []).append(other)
                if method in {"update", "digest"} and self._mentions_password(self.arguments(other)):
                    index.password_receivers.add(text(owner))
            elif (other.type == "object_creation_expression"
                    and self.t.class_name(other.child_by_field_name("type")) == "PBEKeySpec"):
                index.key_specs.append(other)
        return index

    @staticmethod
    def _mentions_password(arguments: list[Node]) -> bool:
        return any(n.type == "identifier" and PASSWORD_RE.search(text(n)) for a in arguments for n in walk(a))

    def receiver(self, node: Node) -> str | None:
        """Nom de la variable qui reçoit le résultat de `node`."""
        declarator = self.t.parent(node)
        if declarator is None or declarator.type not in {"variable_declarator", "assignment_expression"}:
            return None
        target = declarator.child_by_field_name("name") or declarator.child_by_field_name("left")
        return text(target) if target is not None else None

    def next_call(self, node: Node, method: str) -> Node | None:
        """Premier `variable.method(...)` écrit après `node`, dans la même méthode."""
        target = self.receiver(node)
        if target is None:
            return None
        calls = self.method_index(self.method_scope(node)).calls.get(f"{target}.{method}", [])
        return _first_after(calls, node)

    # ── appels statiques ──────────────────────────────────────────────────
    def on_invocation(self, node: Node) -> None:
        name = text(node.child_by_field_name("name"))
        owner = node.child_by_field_name("object")
        args = self.arguments(node)
        cls = self.t.class_name(owner)
        self.through_wrapper(node, name, owner, args)
        if name == "getInstance" and cls is not None:
            self.get_instance(node, cls, args)
        elif cls == "DigestUtils":
            lower = name.lower().removesuffix("hex").removesuffix("asbytes")
            if lower.startswith("get") and lower.endswith("digest"):  # getSha1Digest()
                lower = lower[3:-6]
            digest = hash_name(lower)
            if digest:
                self.out.emit(node, digest, usage=self.hash_usage(node, args), symbol=f"DigestUtils.{name}")
        elif cls == "Hashing":
            digest = hash_name(name)
            if digest:
                self.out.emit(node, digest, usage=self.hash_usage(node, args), symbol=f"Hashing.{name}")
        elif name == "random" and owner is not None and text(owner) == "Math":
            self.insecure_random(node, "Math.random")
        elif name == "setHostnameVerifier" and args:
            self.hostname_verifier(node, args[0])
        elif name == "setEnabledProtocols":
            for child in walk(node):
                if child.type == "string_literal":
                    protocol = PROTOCOLS.get(str(self.t.value(child)))
                    if protocol and protocol not in {"TLSv1.2", "TLSv1.3"}:
                        self.out.emit(node, protocol, kind="protocol", symbol=name)
        elif (name == "forName" and owner is not None and text(owner) == "Class"
                and args and not isinstance(self.t.value(args[0]), str)):
            self.out.blind(node, "classe chargée par réflexion (Class.forName)")

    def hash_usage(self, node: Node, args: list[Node]) -> str:
        scope_names = self.t.scope_of(node).names()
        if any(KDF_IMPLEMENTATION_RE.search(n) for n in scope_names):
            return "kdf"
        target = self.receiver(node)
        if self._mentions_password(args) or (
                target is not None and target in self.method_index(self.method_scope(node)).password_receivers):
            return "password-hash"
        if any("fingerprint" in n.lower() for n in scope_names):
            return "fingerprint"
        return "unknown"

    def get_instance(self, node: Node, cls: str, args: list[Node]) -> None:
        symbol = f"{cls}.getInstance"
        if cls not in {"MessageDigest", "Cipher", "KeyPairGenerator", "KeyGenerator", "Signature", "Mac",
                       "KeyAgreement", "SecretKeyFactory", "SSLContext"}:
            return
        value = self.t.value(args[0]) if args else UNKNOWN
        if not isinstance(value, str):
            self.out.blind(node, f"algorithme choisi à l'exécution ({symbol})")
            self.out.unresolved(node, symbol)
            return
        upper = value.upper()
        if cls == "MessageDigest":
            digest = hash_name(value)
            if digest:
                self.out.emit(node, digest, usage=self.hash_usage(node, []), symbol=symbol)
            else:
                self.out.unresolved(node, symbol)
        elif cls == "Cipher":
            self.cipher(node, value, symbol)
        elif cls == "Mac":
            self.out.hmac(node, hash_name(upper.removeprefix("HMAC").lstrip("-")), symbol)
        elif cls == "Signature":
            self.signature(node, upper, symbol)
        elif cls == "SSLContext":
            if value in PROTOCOLS:
                self.out.emit(node, PROTOCOLS[value], kind="protocol", symbol=symbol)
        elif cls == "SecretKeyFactory":
            if upper.startswith("PBKDF2"):
                digest = hash_name(upper.removeprefix("PBKDF2WITHHMAC"))
                self.out.pbkdf2(node, digest, self.pbe_iterations(node), symbol)
            elif upper in CIPHERS:
                self.out.emit(node, CIPHERS[upper], usage="encryption", symbol=symbol)
        elif cls == "KeyGenerator":
            if upper in CIPHERS:
                size = self.initial_size(node, "init")
                self.out.emit(node, CIPHERS[upper], key_size=size, usage="encryption", symbol=symbol)
            elif upper.startswith("HMAC"):
                self.out.hmac(node, hash_name(upper.removeprefix("HMAC")), symbol)
        elif cls in {"KeyPairGenerator", "KeyAgreement"}:
            self.key_pair(node, cls, upper, symbol)

    def initial_size(self, node: Node, method: str) -> int | None:
        call = self.next_call(node, method)
        args = self.arguments(call) if call is not None else []
        size = self.t.value(args[0]) if args else UNKNOWN
        return size if type(size) is int else None

    def pbe_iterations(self, node: Node) -> object:
        """`new PBEKeySpec(mot_de_passe, sel, itérations, longueur)` dans la même méthode."""
        specs = self.method_index(self.method_scope(node)).key_specs
        spec = _first_after(specs, node) or (specs[0] if specs else None)
        args = self.arguments(spec) if spec is not None else []
        return self.t.value(args[2]) if len(args) >= 3 else UNKNOWN

    def cipher(self, node: Node, transformation: str, symbol: str) -> None:
        parts = transformation.split("/")
        algorithm = parts[0].upper()
        mode = parts[1].upper() if len(parts) > 1 else None
        padding = parts[2].upper() if len(parts) > 2 else ""
        if algorithm == "RSA":
            flags = {"pkcs1v15-encryption"} if padding == "PKCS1PADDING" or len(parts) == 1 else set()
            self.out.emit(node, "RSA", usage="encryption", symbol=symbol, flags=flags)
            return
        size = None
        if algorithm.startswith(("AES_", "AES-")):
            size, algorithm = (int(algorithm[4:]) if algorithm[4:].isdigit() else None), "AES"
        if algorithm not in CIPHERS:
            self.out.unresolved(node, symbol, "encryption")
            return
        name = CIPHERS[algorithm]
        if mode is None and name in {"AES", "DES", "3DES", "Blowfish", "RC2", "SM4"}:
            mode = "ECB"  # valeur par défaut du fournisseur SunJCE
        if name in {"ChaCha20", "ChaCha20-Poly1305", "RC4"}:
            mode = None
        self.out.emit(node, name, key_size=size, mode=mode, usage="encryption", symbol=symbol)

    def signature(self, node: Node, upper: str, symbol: str) -> None:
        if "WITH" in upper:
            digest_part, _, family = upper.partition("WITH")
            digest = hash_name(digest_part)
            if digest:
                self.out.emit(node, digest, usage="signature", symbol=symbol)
            family = family.split("AND")[0].replace("/PSS", "")
            if family in {"RSA", "RSAANDMGF1"}:
                self.out.emit(node, "RSA", usage="signature", symbol=symbol)
            elif family in {"ECDSA", "DSA"}:
                self.out.emit(node, family, usage="signature", symbol=symbol)
        elif upper in KEY_ALGORITHMS:
            self.out.emit(node, KEY_ALGORITHMS[upper][0], usage="signature", symbol=symbol)
        else:
            self.out.unresolved(node, symbol, "signature")

    def key_pair(self, node: Node, cls: str, upper: str, symbol: str) -> None:
        if upper not in KEY_ALGORITHMS:
            self.out.unresolved(node, symbol)
            return
        algorithm, usage = KEY_ALGORITHMS[upper]
        if cls == "KeyAgreement":
            usage = "key-establishment"
            algorithm = "ECDH" if algorithm == "EC" else algorithm
        curve, bits = None, None
        if cls == "KeyPairGenerator":
            call = self.next_call(node, "initialize")
            args = self.arguments(call) if call is not None else []
            if args:
                size = self.t.value(args[0])
                if type(size) is int:
                    bits = size
                elif args[0].type == "object_creation_expression" and self.t.class_name(
                        args[0].child_by_field_name("type")) == "ECGenParameterSpec":
                    inner = self.arguments(args[0])
                    name = self.t.value(inner[0]) if inner else None
                    if isinstance(name, str):
                        curve, bits = CURVES.get(name.lower(), (name, None))
        flags = set()
        if cls == "KeyPairGenerator" and algorithm in {"RSA", "DSA", "DH"} and bits is None:
            flags = {"unresolved"}
        self.out.emit(node, algorithm, key_size=bits, curve=curve, usage=usage, symbol=symbol, flags=flags,
                      confidence="low" if flags else "high")

    # ── constructions et configuration ────────────────────────────────────
    def on_creation(self, node: Node) -> None:
        cls = self.t.class_name(node.child_by_field_name("type"))
        if cls == "Random":
            self.insecure_random(node, "java.util.Random")
        elif cls == "SecretKeySpec":
            args = self.arguments(node)
            value = self.t.value(args[-1]) if args else UNKNOWN
            if isinstance(value, str):
                self.secret_key(node, value.upper())

    def secret_key(self, node: Node, upper: str) -> None:
        """`new SecretKeySpec(octets, "AES" | "HmacSHA256")`."""
        calls = self.method_index(self.method_scope(node)).calls
        mac = upper.startswith("HMAC")
        # Déjà dit, avec plus de détails, par le Cipher ou le Mac de la même méthode.
        used = calls.get("Mac.getInstance" if mac else "Cipher.getInstance")
        if mac and not used:
            self.out.hmac(node, hash_name(upper.removeprefix("HMAC").lstrip("-")), "new SecretKeySpec")
        elif upper in CIPHERS and (not used or upper != "AES"):
            self.out.emit(node, CIPHERS[upper], usage="encryption", symbol="new SecretKeySpec")

    def insecure_random(self, node: Node, symbol: str) -> None:
        names = list(self.t.scope_of(node).names())
        current = self.t.parent(node)
        steps = 0
        while current is not None and steps < 40 and current.type not in {"block", "class_body", "program"}:
            if current.type == "variable_declarator":
                names.append(text(current.child_by_field_name("name")))
            elif current.type == "assignment_expression":
                names.append(text(current.child_by_field_name("left"))[:80])
            current, steps = self.t.parent(current), steps + 1
        if any(SECRET_RE.search(n) for n in names if n):
            self.out.emit(node, "insecure-random", usage="random", symbol=symbol, confidence="medium")

    def hostname_verifier(self, node: Node, argument: Node) -> None:
        accepts_all = False
        if argument.type == "lambda_expression":
            body = argument.child_by_field_name("body")
            accepts_all = body is not None and text(body).replace(" ", "") in {"true", "{returntrue;}"}
        elif "NoopHostnameVerifier" in text(argument) or "ALLOW_ALL" in text(argument):
            accepts_all = True
        if accepts_all:
            self.out.emit(node, "TLS-unverified", kind="config", symbol="setHostnameVerifier")

    def on_field(self, node: Node) -> None:
        if text(node.child_by_field_name("field")) == "ALLOW_ALL_HOSTNAME_VERIFIER":
            parent = self.t.parent(node)
            if parent is None or parent.type != "argument_list":
                self.out.emit(node, "TLS-unverified", kind="config", symbol="ALLOW_ALL_HOSTNAME_VERIFIER")

    def on_method(self, node: Node) -> None:
        """TrustManager qui ne vérifie rien : `checkServerTrusted` vide."""
        name = text(node.child_by_field_name("name"))
        body = node.child_by_field_name("body")
        if name != "checkServerTrusted" or body is None:
            if (name == "verify" and body is not None and "HostnameVerifier" in self._implemented(node)
                    and text(body).replace(" ", "").replace("\n", "") == "{returntrue;}"):
                self.out.emit(node, "TLS-unverified", kind="config", symbol="HostnameVerifier.verify")
            return
        statements = [c for c in body.named_children if "comment" not in c.type]
        if not statements or all(text(s).strip() == "return;" for s in statements):
            self.out.emit(node, "TLS-unverified", kind="config", symbol="checkServerTrusted vide")

    def _implemented(self, node: Node) -> str:
        current = self.t.parent(node)
        for _ in range(4):
            if current is None:
                break
            if current.type == "class_declaration":
                interfaces = current.child_by_field_name("interfaces")
                return text(interfaces) if interfaces is not None else ""
            if current.type == "object_creation_expression":
                return text(current.child_by_field_name("type"))
            current = self.t.parent(current)
        return ""
