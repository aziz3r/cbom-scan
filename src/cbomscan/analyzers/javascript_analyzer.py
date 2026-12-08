"""Analyse statique JavaScript et TypeScript (Node, Web Crypto, bibliothèques courantes)."""

from __future__ import annotations

from typing import Any

import tree_sitter_javascript
import tree_sitter_typescript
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

_GRAMMARS = {
    "js": Language(tree_sitter_javascript.language()),
    "ts": Language(tree_sitter_typescript.language_typescript()),
    "tsx": Language(tree_sitter_typescript.language_tsx()),
}
_SUFFIX_GRAMMAR = {".ts": "ts", ".mts": "ts", ".cts": "ts", ".tsx": "tsx"}

_FUNCTIONS = frozenset({"function_declaration", "function_expression", "arrow_function", "method_definition",
                        "generator_function", "generator_function_declaration", "class_declaration"})
_WRAPPERS = {"parenthesized_expression", "await_expression", "as_expression", "non_null_expression",
             "satisfies_expression", "type_assertion"}

MODULE_ALIASES = {"node:crypto": "crypto", "bcryptjs": "bcrypt", "node:tls": "tls", "node:https": "https"}
UNSUPPORTED_LIBRARIES = ("node-forge", "elliptic", "tweetnacl", "libsodium", "libsodium-wrappers", "jsrsasign",
                         "openpgp", "sjcl", "node-rsa", "@noble/", "jose", "md5", "sha1", "js-sha256", "blake3")

NODE_CURVES = {"prime192v1": ("P-192", 192), "secp192r1": ("P-192", 192), "secp224r1": ("P-224", 224),
               "prime256v1": ("P-256", 256), "secp256r1": ("P-256", 256), "p-256": ("P-256", 256),
               "secp384r1": ("P-384", 384), "p-384": ("P-384", 384), "secp521r1": ("P-521", 521),
               "p-521": ("P-521", 521), "secp256k1": ("secp256k1", 256)}
MODP_GROUPS = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072, "modp16": 4096,
               "modp17": 6144, "modp18": 8192}
MODERN_KEYS = {"ed25519": ("Ed25519", "signature"), "ed448": ("Ed448", "signature"),
               "x25519": ("X25519", "key-establishment"), "x448": ("X448", "key-establishment")}
LEGACY_PROTOCOLS = {"TLSv1": "TLSv1.0", "TLSv1.0": "TLSv1.0", "TLSv1.1": "TLSv1.1", "SSLv3": "SSLv3",
                    "TLSv1_method": "TLSv1.0", "TLSv1_1_method": "TLSv1.1", "SSLv3_method": "SSLv3",
                    "SSLv2_method": "SSLv2"}
JWT_FAMILIES = {"HS": "HMAC", "RS": "RSA", "PS": "RSA", "ES": "ECDSA"}
JWT_CURVES = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}
CRYPTO_JS_HASHES = {"MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
                    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3": "SHA3-512"}
CRYPTO_JS_CIPHERS = {"AES": "AES", "DES": "DES", "TripleDES": "3DES", "RC4": "RC4", "RC4Drop": "RC4",
                     "Blowfish": "Blowfish"}


def module_name(source: str) -> str:
    source = MODULE_ALIASES.get(source, source)
    if source.startswith("crypto-js/"):
        part = source.split("/", 1)[1].removesuffix(".js")
        names = {**{k.lower(): k for k in CRYPTO_JS_HASHES}, **{k.lower(): k for k in CRYPTO_JS_CIPHERS},
                 "tripledes": "TripleDES", "pbkdf2": "PBKDF2"}
        if part.startswith("hmac-"):
            return f"crypto-js.Hmac{part[5:].upper()}"
        return f"crypto-js.{names.get(part, part)}"
    return source


def parse_cipher(name: str) -> tuple[str, int | None, str | None] | None:
    """Nom OpenSSL : « aes-256-gcm », « des-ede3-cbc », « rc4 »."""
    lower = name.lower()
    parts = lower.split("-")
    mode = parts[-1].upper() if parts[-1] in {"ecb", "cbc", "gcm", "ctr", "cfb", "ofb", "ccm", "xts", "ocb"} else None
    if lower.startswith(("aes", "id-aes")):
        size = next((int(p) for p in parts if p in {"128", "192", "256"}), None)
        for compact in ("128", "192", "256"):
            if lower.startswith(f"aes{compact}"):
                size, mode = int(compact), mode or "CBC"
        return "AES", size, mode
    if lower.startswith(("des-ede", "des3")) or lower == "des-ede3":
        return "3DES", None, mode
    if lower.startswith("des"):
        return "DES", None, mode
    if lower.startswith("rc4"):
        return "RC4", None, None
    if lower.startswith("rc2"):
        return "RC2", None, mode
    if lower.startswith("bf") or lower.startswith("blowfish"):
        return "Blowfish", None, mode
    if lower.startswith("chacha20"):
        return ("ChaCha20-Poly1305" if "poly1305" in lower else "ChaCha20"), None, None
    if lower.startswith("camellia"):
        return "Camellia", None, mode
    return None


class _Tree(SourceTree):
    scope_types = _FUNCTIONS

    def __init__(self, root: Node, path: str = "", project: Project | None = None):
        self.imported: set[str] = set()
        self.path = path
        self.project = project
        super().__init__(root)

    def resolve_specifier(self, source: str) -> str:
        """« ./config » -> « @config.js| » ; la racine d'un paquet du projet -> son nom."""
        if self.project is not None and source.startswith("."):
            found = self.project.js_module(self.path, source)
            if found is not None:
                return module_name(found.removeprefix("paquet:")) if found.startswith("paquet:") else f"@{found}|"
        return module_name(source)

    def _external(self, fqn: str) -> tuple[ModuleFacts, str] | None:
        if self.project is None or not fqn.startswith("@") or "|." not in fqn:
            return None
        relative, _, member = fqn[1:].partition("|.")
        return self.project.js_facts(relative), member

    # ── déclarations ──────────────────────────────────────────────────────
    def declare(self, node: Node, scope: Scope, inner: Scope) -> None:
        kind = node.type
        if kind == "import_statement":
            self._declare_import(node, scope)
        elif kind == "variable_declarator":
            self._declare_variable(node, scope)
        elif kind == "assignment_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                scope.bind(text(left), Binding("value", node=right))
        elif kind in {"formal_parameters"}:
            for child in walk(node):
                if child.type in {"identifier", "shorthand_property_identifier_pattern"}:
                    inner.bind(text(child), Binding("other"))
        elif kind == "arrow_function":
            parameter = node.child_by_field_name("parameter")
            if parameter is not None:
                inner.bind(text(parameter), Binding("other"))
        elif kind in {"function_declaration", "class_declaration"}:
            name = node.child_by_field_name("name")
            if name is not None:
                scope.bind(text(name), Binding("other"))

    def _declare_import(self, node: Node, scope: Scope) -> None:
        source = node.child_by_field_name("source")
        if source is None:  # TypeScript : import x = require("y")
            for child in node.named_children:
                if child.type == "import_require_clause":
                    names = [c for c in child.named_children if c.type == "identifier"]
                    strings = [c for c in child.named_children if c.type == "string"]
                    if names and strings:
                        self._bind_module(scope, text(names[0]), self._literal(strings[0]))
            return
        module = self.resolve_specifier(self._literal(source))
        self.imported.add(module)
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for child in clause.named_children:
                if child.type == "identifier":
                    scope.bind(text(child), Binding("import", module))
                elif child.type == "namespace_import":
                    for name in child.named_children:
                        scope.bind(text(name), Binding("import", module))
                elif child.type == "named_imports":
                    for specifier in child.named_children:
                        original = text(specifier.child_by_field_name("name"))
                        alias = specifier.child_by_field_name("alias")
                        target = module if original == "default" else f"{module}.{original}"
                        scope.bind(text(alias) if alias is not None else original, Binding("import", target))

    def _bind_module(self, scope: Scope, name: str, source: str) -> None:
        module = self.resolve_specifier(source)
        self.imported.add(module)
        scope.bind(name, Binding("import", module))

    @staticmethod
    def _literal(node: Node) -> str:
        return "".join(text(c) for c in node.named_children if c.type == "string_fragment")

    def required_module(self, node: Node | None) -> str | None:
        """`require("x")`, `await import("x")`, et leurs membres."""
        while node is not None and node.type in _WRAPPERS and node.named_children:
            node = node.named_children[0]
        if node is None:
            return None
        if node.type == "member_expression":
            base = self.required_module(node.child_by_field_name("object"))
            return f"{base}.{text(node.child_by_field_name('property'))}" if base else None
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or text(function) not in {"require", "import"} or arguments is None:
            return None
        strings = [c for c in arguments.named_children if c.type == "string"]
        return self.resolve_specifier(self._literal(strings[0])) if strings else None

    def _declare_variable(self, node: Node, scope: Scope) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return
        module = self.required_module(value)
        if module:
            self.imported.add(module.split(".")[0] if module.startswith("crypto.") else module)
        if name.type == "identifier":
            if module:
                scope.bind(text(name), Binding("import", module))
            elif value is not None:
                scope.bind(text(name), Binding("value", node=value))
            else:
                scope.bind(text(name), Binding("other"))
            return
        if name.type != "object_pattern":
            return
        for child in name.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                key = local = text(child)
            elif child.type == "pair_pattern":
                key = text(child.child_by_field_name("key"))
                local = text(child.child_by_field_name("value"))
            else:
                continue
            if module:
                scope.bind(local, Binding("import", f"{module}.{key}"))
            elif value is not None:
                scope.bind(local, Binding("member", key, value))

    # ── interrogation ─────────────────────────────────────────────────────
    def unwrap(self, node: Node | None) -> Node | None:
        while node is not None and node.type in _WRAPPERS and node.named_children:
            node = node.named_children[0]
        return node

    def fqn(self, node: Node | None, depth: int = 0) -> str | None:
        node = self.unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return None
        if node.type in {"identifier", "shorthand_property_identifier"}:
            binding = self.scope_of(node).lookup(text(node))
            if binding is None:  # global du langage ou du navigateur
                return f"global.{text(node)}"
            if binding.kind == "import":
                return self.through_project(binding.fqn)
            if binding.kind == "member" and binding.node is not None:
                base = self.fqn(binding.node, depth + 1)
                return f"{base}.{binding.fqn}" if base else None
            if binding.kind == "value":
                return self.fqn(binding.node, depth + 1)
            return None
        if node.type == "member_expression":
            base = self.fqn(node.child_by_field_name("object"), depth + 1)
            return self.through_project(f"{base}.{text(node.child_by_field_name('property'))}") if base else None
        if node.type == "subscript_expression":
            base = self.fqn(node.child_by_field_name("object"), depth + 1)
            index = self.value(node.child_by_field_name("index"), depth + 1)
            return f"{base}.{index}" if base and isinstance(index, str) else None
        if node.type == "call_expression":
            return self.required_module(node)
        return None

    def follow(self, node: Node | None, depth: int = 0) -> Node | None:
        node = self.unwrap(node)
        while node is not None and node.type in {"identifier", "shorthand_property_identifier"} and depth <= MAX_DEPTH:
            binding = self.scope_of(node).lookup(text(node))
            if binding is None or binding.kind != "value":
                break
            node, depth = self.unwrap(binding.node), depth + 1
        return node

    def value(self, node: Node | None, depth: int = 0) -> Any:
        node = self.unwrap(node)
        if node is None or depth > MAX_DEPTH:
            return UNKNOWN
        kind = node.type
        if kind == "string":
            return self._literal(node)
        if kind == "template_string":
            if any(c.type == "template_substitution" for c in node.named_children):
                return UNKNOWN
            return text(node)[1:-1]
        if kind == "number":
            try:
                return int(text(node).replace("_", ""), 0)
            except ValueError:
                return UNKNOWN
        if kind in {"true", "false"}:
            return kind == "true"
        if kind in {"null", "undefined"}:
            return None
        if kind == "array":
            return [self.value(c, depth + 1) for c in node.named_children if c.type != "comment"]
        if kind == "binary_expression":
            left = self.value(node.child_by_field_name("left"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            operator = text(node.child_by_field_name("operator"))
            if isinstance(left, str) and isinstance(right, str) and operator == "+":
                return left + right if len(left) + len(right) < 200 else UNKNOWN
            if type(left) is int and type(right) is int and abs(left) < 2**32 and abs(right) < 2**32:
                if operator == "*":
                    return left * right
                if operator == "+":
                    return left + right
                if operator == "<<" and 0 <= right < 32:
                    return left << right
            return UNKNOWN
        if kind in {"identifier", "shorthand_property_identifier"}:
            binding = self.scope_of(node).lookup(text(node))
            if binding is not None and binding.kind == "value":
                return self.value(binding.node, depth + 1)
            if binding is not None and binding.kind == "import":
                return self.project_constant(binding.fqn)
        if kind == "member_expression":
            fqn = self.fqn(node)
            return self.project_constant(fqn) if fqn else UNKNOWN
        return UNKNOWN

    def through_project(self, fqn: str) -> str:
        found = self._external(fqn)
        return found[0].aliases.get(found[1], fqn) if found else fqn

    def project_constant(self, fqn: str) -> Any:
        found = self._external(fqn)
        return found[0].constants.get(found[1], UNKNOWN) if found else UNKNOWN

    def property(self, node: Node | None, name: str) -> Node | None:
        """Valeur d'une propriété dans un objet littéral (éventuellement via une variable)."""
        node = self.follow(node)
        if node is None or node.type != "object":
            return None
        for child in node.named_children:
            if child.type == "pair":
                key = child.child_by_field_name("key")
                if key is not None and text(key).strip("\"'") == name:
                    return child.child_by_field_name("value")
            elif child.type == "shorthand_property_identifier" and text(child) == name:
                return child
        return None


class JavaScriptAnalyzer:
    def __init__(self) -> None:
        self._parsers = {name: Parser(language) for name, language in _GRAMMARS.items()}

    def inspect(self, source: bytes, path: str, project: Project | None = None) -> Analysis:
        grammar = _SUFFIX_GRAMMAR.get(path[path.rfind("."):].lower(), "js")
        root = self._parsers[grammar].parse(source).root_node
        try:
            tree = _Tree(root, path, project)
        except TreeTooDeep:
            return Analysis([], True)
        run = _Run(tree, Collector(source, path))
        run.visit()
        return Analysis(run.out.assets, root.has_error, run.out.blind_spots)


class _Run:
    def __init__(self, tree: _Tree, out: Collector):
        self.t = tree
        self.out = out
        self._password_updates: dict[int, set[str]] = {}

    def visit(self) -> None:
        for node in self.t.nodes:
            if node.type == "call_expression":
                self.on_call(node)
            elif node.type == "pair":
                self.on_pair(node)
            elif node.type == "assignment_expression":
                self.on_assignment(node)
            elif node.type == "new_expression":
                constructor = node.child_by_field_name("constructor")
                if constructor is not None and text(constructor) == "Function":
                    self.out.blind(node, "code construit à l'exécution (new Function)")
        for module in sorted(self.t.imported):
            if any(module == lib or (lib.endswith("/") and module.startswith(lib)) for lib in UNSUPPORTED_LIBRARIES):
                self.out.blind(None, f"bibliothèque non analysée : {module}")

    # ── configuration TLS ─────────────────────────────────────────────────
    def on_pair(self, node: Node) -> None:
        key = text(node.child_by_field_name("key")).strip("\"'")
        value = node.child_by_field_name("value")
        if key == "rejectUnauthorized" and self.t.value(value) is False:
            self.out.emit(node, "TLS-unverified", kind="config", symbol="rejectUnauthorized: false")
        elif key in {"minVersion", "maxVersion", "secureProtocol"}:
            protocol = self.t.value(value)
            if isinstance(protocol, str) and protocol in LEGACY_PROTOCOLS:
                self.out.emit(node, LEGACY_PROTOCOLS[protocol], kind="protocol", symbol=key)

    def on_assignment(self, node: Node) -> None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or "NODE_TLS_REJECT_UNAUTHORIZED" not in text(left):
            return
        if self.t.value(right) in {"0", 0}:
            self.out.emit(node, "TLS-unverified", kind="config", symbol="NODE_TLS_REJECT_UNAUTHORIZED=0")

    # ── appels ────────────────────────────────────────────────────────────
    def on_call(self, node: Node) -> None:
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if function is None or arguments is None or arguments.type != "arguments":
            return
        args = [a for a in arguments.named_children if a.type != "comment"]
        fqn = self.t.fqn(function) or ""
        if text(function) in {"require", "import"}:
            if args and not isinstance(self.t.value(args[0]), str):
                self.out.blind(node, "module chargé choisi à l'exécution")
            return
        if fqn == "global.eval":
            self.out.blind(node, "code construit à l'exécution (eval)")
        elif fqn == "global.Math.random":
            self.insecure_random(node)
        elif ".subtle." in fqn and fqn.startswith(("global.", "crypto.")):
            self.web_crypto(node, fqn.rsplit(".", 1)[-1], args)
        elif fqn.startswith("crypto."):
            self.node_crypto(node, fqn.removeprefix("crypto."), args)
        elif fqn.startswith("jsonwebtoken."):
            self.json_web_token(node, fqn.removeprefix("jsonwebtoken."), args)
        elif fqn.startswith("crypto-js."):
            self.crypto_js(node, fqn.removeprefix("crypto-js."), args)
        elif fqn.startswith(("global.CryptoJS.", "global.window.CryptoJS.")):
            # Navigateur : CryptoJS chargé par une balise <script>, sans import.
            self.crypto_js(node, fqn.split("CryptoJS.", 1)[1], args)
        elif fqn in {"bcrypt.hash", "bcrypt.hashSync", "bcrypt.compare", "bcrypt.compareSync"}:
            self.out.emit(node, "bcrypt", usage="password-hash", symbol=fqn)
        elif fqn in {"argon2.hash", "argon2.verify"}:
            self.out.emit(node, "Argon2id", usage="password-hash", symbol=fqn)
        elif function.type == "subscript_expression":
            base = self.t.fqn(function.child_by_field_name("object")) or ""
            if base.split(".")[0] in {"crypto", "crypto-js"}:
                self.out.blind(node, f"membre de {base} choisi à l'exécution")

    def context_names(self, node: Node) -> list[str]:
        names = list(self.t.scope_of(node).names())
        current = self.t.parent(node)
        steps = 0
        while current is not None and steps < 40 and current.type not in {"statement_block", "program"}:
            if current.type == "variable_declarator":
                names.append(text(current.child_by_field_name("name"))[:80])
            elif current.type == "assignment_expression":
                names.append(text(current.child_by_field_name("left"))[:80])
            elif current.type == "pair":
                names.append(text(current.child_by_field_name("key"))[:80])
            elif current.type in {"function_declaration", "method_definition"}:
                names.append(text(current.child_by_field_name("name")))
            current, steps = self.t.parent(current), steps + 1
        return names

    def insecure_random(self, node: Node) -> None:
        if any(SECRET_RE.search(n) for n in self.context_names(node) if n):
            self.out.emit(node, "insecure-random", usage="random", symbol="Math.random", confidence="medium")

    def hash_usage(self, node: Node) -> str:
        """Que hache-t-on ? On regarde la chaîne `createHash(...).update(x)` et la variable."""
        scope_names = self.t.scope_of(node).names()
        if any(KDF_IMPLEMENTATION_RE.search(n) for n in scope_names):
            return "kdf"
        member = self.t.parent(node)
        call = self.t.parent(member)
        if (member is not None and member.type == "member_expression" and call is not None
                and call.type == "call_expression" and text(member.child_by_field_name("property")) == "update"
                and self._mentions_password(call)):
            return "password-hash"
        declarator = self.t.parent(node)
        if declarator is not None and declarator.type == "variable_declarator":
            target = text(declarator.child_by_field_name("name"))
            if target in self._updated_with_password(node):
                return "password-hash"
        if any("fingerprint" in n.lower() for n in scope_names):
            return "fingerprint"
        return "unknown"

    def _mentions_password(self, call: Node) -> bool:
        arguments = call.child_by_field_name("arguments")
        return arguments is not None and any(
            n.type in {"identifier", "property_identifier"} and PASSWORD_RE.search(text(n)) for n in walk(arguments))

    def _updated_with_password(self, node: Node) -> set[str]:
        """Index par portée, construit une fois : `h.update(password)`."""
        scope: Node | None = node
        while scope is not None and scope.type not in _FUNCTIONS and scope.type != "program":
            scope = self.t.parent(scope)
        if scope is None:
            return set()
        found = self._password_updates.get(scope.id)
        if found is None:
            found = self._password_updates[scope.id] = set()
            for other in walk(scope):
                if other.type != "call_expression":
                    continue
                function = other.child_by_field_name("function")
                if (function is not None and function.type == "member_expression"
                        and text(function.child_by_field_name("property")) == "update"
                        and self._mentions_password(other)):
                    found.add(text(function.child_by_field_name("object")))
        return found

    def node_crypto(self, node: Node, name: str, args: list[Node]) -> None:
        def arg(index: int) -> Node | None:
            return args[index] if index < len(args) else None

        def value(index: int) -> Any:
            return self.t.value(arg(index))

        symbol = f"crypto.{name}"
        if name in {"createHash", "hash"}:
            digest = hash_name(value(0))
            if digest:
                usage = self.hash_usage(node)
                self.out.emit(node, digest, usage=usage, symbol=symbol,
                              confidence="medium" if usage == "password-hash" else "high")
            else:
                self.out.unresolved(node, symbol)
        elif name == "createHmac":
            self.out.hmac(node, hash_name(value(0)), symbol)
        elif name in {"createCipheriv", "createDecipheriv", "createCipher", "createDecipher"}:
            self.cipher(node, value(0), symbol)
            if name in {"createCipher", "createDecipher"}:
                # Ces fonctions dérivent la clé d'un mot de passe avec MD5, sans sel.
                self.out.emit(node, "MD5", usage="kdf", symbol=f"{symbol} (dérivation implicite)")
        elif name in {"generateKeyPair", "generateKeyPairSync"}:
            self.key_pair(node, value(0), arg(1), symbol)
        elif name in {"generateKey", "generateKeySync"}:
            if value(0) == "aes":
                size = self.t.value(self.t.property(arg(1), "length"))
                self.out.emit(node, "AES", key_size=size if type(size) is int else None, usage="encryption",
                              symbol=symbol)
        elif name == "createDiffieHellman":
            self.out.key(node, "DH", value(0), "key-establishment", symbol)
        elif name in {"getDiffieHellman", "createDiffieHellmanGroup"}:
            group = value(0)
            self.out.key(node, "DH", MODP_GROUPS.get(group) if isinstance(group, str) else None,
                         "key-establishment", symbol)
        elif name == "createECDH":
            curve, bits = self.curve(value(0))
            self.out.emit(node, "ECDH", curve=curve, key_size=bits, usage="key-establishment", symbol=symbol)
        elif name in {"createSign", "createVerify", "sign", "verify"}:
            digest = hash_name(value(0))
            if digest:
                self.out.emit(node, digest, usage="signature", symbol=symbol)
        elif name in {"pbkdf2", "pbkdf2Sync"}:
            self.out.pbkdf2(node, hash_name(value(4)), value(2), symbol)
        elif name in {"scrypt", "scryptSync"}:
            self.out.emit(node, "scrypt", usage="kdf", symbol=symbol)
        elif name in {"hkdf", "hkdfSync"}:
            self.out.emit(node, "HKDF", usage="kdf", symbol=symbol)
        elif name in {"createPrivateKey", "createPublicKey"}:
            # La clé vient d'un fichier ou d'une variable : algorithme inconnu à la lecture du code.
            self.out.emit(node, "unknown", usage="unknown", symbol=symbol, confidence="low", flags={"unresolved"})
        elif name in {"publicEncrypt", "privateDecrypt"}:
            padding = self.t.property(arg(0), "padding")
            flags = {"pkcs1v15-encryption"} if padding is not None and "RSA_PKCS1_PADDING" in text(padding) else set()
            self.out.emit(node, "RSA", usage="encryption", symbol=symbol, flags=flags)

    def cipher(self, node: Node, name: object, symbol: str) -> None:
        parsed = parse_cipher(name) if isinstance(name, str) else None
        if parsed is None:
            self.out.unresolved(node, symbol, "encryption")
            return
        algorithm, size, mode = parsed
        self.out.emit(node, algorithm, key_size=size, mode=mode, usage="encryption", symbol=symbol)

    def curve(self, name: object) -> tuple[str | None, int | None]:
        if not isinstance(name, str):
            return None, None
        return NODE_CURVES.get(name.lower(), (name, None))

    def key_pair(self, node: Node, kind: object, options: Node | None, symbol: str) -> None:
        def option(key: str) -> Any:
            return self.t.value(self.t.property(options, key))

        if not isinstance(kind, str):
            self.out.unresolved(node, symbol)
        elif kind in {"rsa", "rsa-pss"}:
            usage = "signature" if kind == "rsa-pss" else "unknown"
            self.out.key(node, "RSA", option("modulusLength"), usage, symbol)
        elif kind == "dsa":
            self.out.key(node, "DSA", option("modulusLength"), "signature", symbol)
        elif kind == "dh":
            self.out.key(node, "DH", option("primeLength"), "key-establishment", symbol)
        elif kind == "ec":
            curve, bits = self.curve(option("namedCurve"))
            self.out.emit(node, "EC", curve=curve, key_size=bits, symbol=symbol, confidence="medium")
        elif kind in MODERN_KEYS:
            algorithm, usage = MODERN_KEYS[kind]
            self.out.emit(node, algorithm, usage=usage, symbol=symbol)
        elif kind.startswith(("ml-dsa-", "ml-kem-")):
            usage = "signature" if "dsa" in kind else "key-establishment"
            self.out.emit(node, kind.upper(), usage=usage, symbol=symbol)
        else:
            self.out.unresolved(node, symbol)

    # ── Web Crypto ────────────────────────────────────────────────────────
    def web_crypto(self, node: Node, operation: str, args: list[Node]) -> None:
        positions = {"digest": 0, "generateKey": 0, "importKey": 2, "deriveBits": 0, "deriveKey": 0}
        if operation not in positions or positions[operation] >= len(args):
            return
        algorithm = args[positions[operation]]
        name = self.t.value(algorithm)
        if not isinstance(name, str):
            name = self.t.value(self.t.property(algorithm, "name"))
        symbol = f"subtle.{operation}"
        if not isinstance(name, str):
            self.out.unresolved(node, symbol)
            return
        def option(key: str) -> Node | None:
            return self.t.property(algorithm, key)

        upper = name.upper()
        if operation == "digest":
            digest = hash_name(name)
            if digest:
                self.out.emit(node, digest, symbol=symbol, usage=self.hash_usage(node))
        elif upper.startswith("RSA"):
            usage = "encryption" if upper == "RSA-OAEP" else "signature"
            size = self.t.value(option("modulusLength"))
            if operation == "generateKey":
                self.out.key(node, "RSA", size, usage, symbol)
            else:
                self.out.emit(node, "RSA", usage=usage, symbol=symbol)
        elif upper in {"ECDSA", "ECDH"}:
            curve, bits = self.curve(self.t.value(option("namedCurve")))
            usage = "signature" if upper == "ECDSA" else "key-establishment"
            self.out.emit(node, upper, curve=curve, key_size=bits, usage=usage, symbol=symbol)
        elif upper.startswith("AES-"):
            size = self.t.value(option("length"))
            self.out.emit(node, "AES", key_size=size if type(size) is int else None, mode=upper[4:],
                          usage="encryption", symbol=symbol)
        elif upper == "HMAC":
            declared = option("hash")
            value = self.t.value(declared)
            if not isinstance(value, str):
                value = self.t.value(self.t.property(declared, "name"))
            self.out.hmac(node, hash_name(value), symbol)
        elif upper == "PBKDF2" and operation in {"deriveBits", "deriveKey"}:
            self.out.pbkdf2(node, hash_name(self.t.value(option("hash"))), self.t.value(option("iterations")), symbol)
        elif name.lower() in MODERN_KEYS:
            algorithm_name, usage = MODERN_KEYS[name.lower()]
            self.out.emit(node, algorithm_name, usage=usage, symbol=symbol)
        elif upper.startswith(("ML-DSA-", "ML-KEM-")):
            usage = "signature" if "DSA" in upper else "key-establishment"
            self.out.emit(node, upper, usage=usage, symbol=symbol)

    # ── bibliothèques ─────────────────────────────────────────────────────
    def json_web_token(self, node: Node, name: str, args: list[Node]) -> None:
        symbol = f"jsonwebtoken.{name}"
        options = args[2] if len(args) > 2 else None
        if name == "sign":
            declared = self.t.property(options, "algorithm")
            if declared is None:
                self.out.emit(node, "HMAC-SHA-256", usage="mac", symbol=symbol, confidence="medium")
            else:
                self.jwt_algorithm(node, self.t.value(declared), symbol)
        elif name == "verify":
            declared = self.t.value(self.t.property(options, "algorithms"))
            if isinstance(declared, list) and declared:
                for value in declared:
                    self.jwt_algorithm(node, value, symbol)
            else:
                self.out.unresolved(node, symbol, "signature")

    def jwt_algorithm(self, node: Node, value: object, symbol: str) -> None:
        if not isinstance(value, str):
            self.out.unresolved(node, symbol, "signature")
            return
        upper = value.upper()
        family = JWT_FAMILIES.get(upper[:2])
        if upper == "NONE":
            self.out.emit(node, "JWT-none", usage="signature", symbol=symbol)
        elif family == "HMAC":
            self.out.emit(node, f"HMAC-SHA-{upper[2:]}", usage="mac", symbol=symbol)
        elif family:
            self.out.emit(node, family, curve=JWT_CURVES.get(upper), usage="signature", symbol=symbol)
        else:
            self.out.unresolved(node, symbol, "signature")

    def crypto_js_hash(self, node: Node, name: str, options: Node | None, symbol: str, usage: str) -> None:
        algorithm, flags = CRYPTO_JS_HASHES[name], set()
        if name == "SHA3":  # variante choisie par `outputLength` (512 bits par défaut)
            declared = self.t.property(options, "outputLength")
            length = self.t.value(declared) if declared is not None else 512
            if length in {224, 256, 384, 512}:
                algorithm = f"SHA3-{length}"
            else:
                flags = {"unresolved"}
        self.out.emit(node, algorithm, usage=usage, symbol=symbol, flags=flags)

    def crypto_js_cipher(self, node: Node, name: str, options: Node | None, symbol: str) -> None:
        mode: str | None = None
        if CRYPTO_JS_CIPHERS[name] != "RC4":
            declared = self.t.property(options, "mode")
            mode = (self.t.fqn(declared) or "").rsplit(".", 1)[-1] or None if declared is not None else "CBC"
        self.out.emit(node, CRYPTO_JS_CIPHERS[name], mode=mode, usage="encryption", symbol=symbol)

    def crypto_js(self, node: Node, name: str, args: list[Node]) -> None:
        parts = name.split(".")
        head, symbol = parts[0], f"CryptoJS.{name}"
        if head == "algo" and len(parts) == 3:  # API progressive : CryptoJS.algo.SHA256.create()
            _, algorithm, method = parts
            if algorithm in CRYPTO_JS_HASHES and method == "create":
                self.crypto_js_hash(node, algorithm, args[0] if args else None, symbol, "unknown")
            elif algorithm in CRYPTO_JS_CIPHERS and method in {"createEncryptor", "createDecryptor"}:
                self.crypto_js_cipher(node, algorithm, args[1] if len(args) > 1 else None, symbol)
            return
        if head in CRYPTO_JS_HASHES and len(parts) == 1:
            usage = "password-hash" if any(
                n.type == "identifier" and PASSWORD_RE.search(text(n)) for a in args for n in walk(a)) else "unknown"
            self.crypto_js_hash(node, head, args[1] if len(args) > 1 else None, symbol, usage)
        elif head.startswith("Hmac") and len(parts) == 1:
            self.out.hmac(node, hash_name(head[4:]), symbol)
        elif head in CRYPTO_JS_CIPHERS and len(parts) == 2 and parts[1] in {"encrypt", "decrypt"}:
            options = args[2] if len(args) > 2 else None
            self.crypto_js_cipher(node, head, options, symbol)
            # Une chaîne à la place de la clé est un mot de passe : CryptoJS en dérive la clé,
            # avec MD5 et une seule itération sauf si l'option `hasher` en choisit un autre.
            if len(args) > 1 and isinstance(self.t.value(args[1]), str) and self.t.property(options, "hasher") is None:
                self.out.emit(node, "MD5", usage="kdf", symbol=f"{symbol} (dérivation implicite)")
        elif head == "PBKDF2":
            options = args[2] if len(args) > 2 else None
            declared = self.t.property(options, "iterations")
            iterations = self.t.value(declared) if declared is not None else 1
            self.out.pbkdf2(node, "SHA-1", iterations, symbol)


def module_facts(data: bytes, relative: str, project: Project) -> ModuleFacts:
    """Constantes et réexports qu'un module met à disposition."""
    facts = ModuleFacts()
    grammar = _SUFFIX_GRAMMAR.get(relative[relative.rfind("."):].lower(), "js")
    root = Parser(_GRAMMARS[grammar]).parse(data).root_node
    try:
        tree = _Tree(root, relative, project)
    except TreeTooDeep:
        return facts

    def record(name: str, node: Node) -> None:
        value = tree.value(node)
        if value is not UNKNOWN:
            facts.constants[name] = value
        elif target := tree.fqn(node):
            facts.aliases[name] = target

    for name in tree.module.bindings:
        binding = tree.module.lookup(name)
        if binding is None:
            continue
        if binding.kind == "value" and binding.node is not None:
            record(name, binding.node)
        elif binding.kind == "import":
            facts.aliases[name] = tree.through_project(binding.fqn)
    for node in tree.nodes:  # CommonJS : exports.X = …, module.exports = { … }
        if node.type != "assignment_expression":
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            continue
        target = text(left)
        if target.startswith(("exports.", "module.exports.")):
            record(target.rsplit(".", 1)[-1], right)
        elif target == "module.exports" and right.type == "object":
            for child in right.named_children:
                if child.type == "pair":
                    value_node = child.child_by_field_name("value")
                    if value_node is not None:
                        record(text(child.child_by_field_name("key")).strip("\"'"), value_node)
                elif child.type == "shorthand_property_identifier":
                    record(text(child), child)
    return facts
