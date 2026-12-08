"""Résolution de noms au-dessus de l'arbre Tree-sitter.

Tree-sitter donne la syntaxe, pas le sens. Ce module reconstruit le minimum
nécessaire : portées, alias d'import et constantes simples. La résolution est
volontairement prudente : en cas d'ambiguïté, elle répond « inconnu ».
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from tree_sitter import Node

from ..project import Project, python_package_of

UNKNOWN = object()  # valeur qu'on ne sait pas évaluer
MISSING = object()  # argument absent d'un appel

MAX_DEPTH = 8
# CPython refuse plus de 200 niveaux de parenthèses : au-delà, ce n'est pas du code
# exécutable, mais un fichier fabriqué pour ralentir l'analyse.
MAX_TREE_DEPTH = 1000


class TreeTooDeep(ValueError):
    pass
_SCOPE_NODES = {"function_definition", "class_definition", "lambda"}
# Classes dont les méthodes équivalent aux fonctions d'un module : `PyJWT().encode` ≡ `jwt.encode`.
INSTANCE_CLASSES = {
    "jwt.PyJWT": "jwt", "jwt.api_jwt.PyJWT": "jwt",
    "requests.Session": "requests", "requests.session": "requests", "requests.sessions.Session": "requests",
    "httpx.Client": "httpx", "httpx.AsyncClient": "httpx",
}
# Noms de bibliothèques : un fichier du projet du même nom ne doit jamais les masquer.
LIBRARY_ROOTS = {"hashlib", "hmac", "ssl", "jwt", "jose", "cryptography", "Crypto", "OpenSSL", "requests", "httpx",
                 "bcrypt", "argon2", "random", "secrets", "os", "importlib"}
_FOLLOWED_VALUES = {"identifier", "attribute", "call", "subscript"}


def text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8", "replace") if node is not None else ""


def walk(node: Node) -> Iterator[Node]:
    """Parcours préfixe itératif (pas de limite de récursion Python)."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.named_children))


@dataclass(frozen=True)
class Binding:
    kind: str  # import | value | param | other
    fqn: str = ""
    node: Node | None = None


class Scope:
    def __init__(self, parent: Scope | None, kind: str, name: str = ""):
        self.parent = parent
        self.kind = kind
        self.name = name
        self.bindings: dict[str, list[Binding]] = {}
        self.merged: dict[str, Binding] = {}  # rempli après la collecte, jamais avant
        self.attributes: dict[str, list[Node]] = {}  # classe : valeurs affectées à self.<nom>

    def bind(self, name: str, binding: Binding) -> None:
        self.bindings.setdefault(name, []).append(binding)

    def function_names(self) -> list[str]:
        names: list[str] = []
        scope: Scope | None = self
        while scope is not None:
            if scope.kind in {"function_definition", "class_definition"}:
                names.append(scope.name)
            scope = scope.parent
        return names


def canonical(fqn: str) -> str:
    """Unifie les noms équivalents."""
    if fqn == "Cryptodome" or fqn.startswith("Cryptodome."):
        return "Crypto" + fqn[len("Cryptodome") :]
    if fqn.startswith("jose.jwt."):
        return "jwt." + fqn[len("jose.jwt.") :]
    return fqn


class Resolver:
    def __init__(self, root: Node, path: str = "", project: Project | None = None):
        self.path = path
        self.project = project
        self._parameters: dict[tuple[int, str], tuple[int, Node | None]] = {}  # (portée, nom) -> position, défaut
        self.module = Scope(None, "module")
        self._scopes: dict[int, Scope] = {root.id: self.module}
        # Portée de chaque nœud, calculée une fois. Remonter les parents un à un
        # coûte O(profondeur) par nœud avec Tree-sitter : sans cache, des appels
        # imbriqués f(f(f(...))) deviennent cubiques.
        self._scope_of_node: dict[int, Scope] = {root.id: self.module}
        self._parents: dict[int, Node] = {}
        self.imported_modules: set[str] = set()
        self.fixtures: dict[str, Node] = {}  # fixture pytest -> annotation de retour
        self._collect(root, self.module)

    # ── construction des portées ──────────────────────────────────────────
    def _collect(self, root: Node, scope: Scope) -> None:
        stack: list[tuple[Node, Scope, int]] = [(c, scope, 1) for c in reversed(root.named_children)]
        while stack:
            node, current, depth = stack.pop()
            if depth > MAX_TREE_DEPTH:
                raise TreeTooDeep(f"imbrication supérieure à {MAX_TREE_DEPTH} niveaux")
            inner = current
            self._scope_of_node[node.id] = current
            children = node.named_children  # chaque accès reconstruit la liste : une seule fois
            for child in children:
                self._parents[child.id] = node
            if node.type in _SCOPE_NODES:
                name = text(node.child_by_field_name("name"))
                if name:
                    current.bind(name, Binding("other"))
                inner = Scope(current, node.type, name)
                self._scopes[node.id] = inner
                self._bind_parameters(node.child_by_field_name("parameters"), inner)
                self._record_fixture(node, name)
            else:
                self._bind_statement(node, current)
            stack.extend((c, inner, depth + 1) for c in reversed(children))

    def _record_fixture(self, node: Node, name: str) -> None:
        """`@pytest.fixture def jwt() -> PyJWT` : le paramètre `jwt` des tests est un PyJWT."""
        returns = node.child_by_field_name("return_type")
        decorated = self._parents.get(node.id)
        if returns is None or decorated is None or decorated.type != "decorated_definition":
            return
        if any("fixture" in text(child) for child in decorated.named_children if child.type == "decorator"):
            self.fixtures[name] = returns

    def _bind_parameters(self, params: Node | None, scope: Scope) -> None:
        if params is None:
            return
        position = 0
        for param in params.named_children:
            target: Node | None = param
            if param.type in {"default_parameter", "typed_default_parameter"}:
                target = param.child_by_field_name("name")
            elif param.type in {"typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"}:
                target = param.named_children[0] if param.named_children else None
            if target is not None and target.type == "identifier":
                scope.bind(text(target), Binding("param", text(target), param.child_by_field_name("type")))
                if text(target) not in {"self", "cls"}:
                    self._parameters[(id(scope), text(target))] = (position, param.child_by_field_name("value"))
                    position += 1

    def _bind_statement(self, node: Node, scope: Scope) -> None:
        kind = node.type
        if kind == "import_statement":
            for child in node.children_by_field_name("name"):
                if child.type == "aliased_import":
                    module = text(child.child_by_field_name("name"))
                    scope.bind(
                        text(child.child_by_field_name("alias")),
                        Binding("import", canonical(module)),
                    )
                else:
                    module = text(child)
                    top = module.split(".")[0]
                    scope.bind(top, Binding("import", canonical(top)))
                self.imported_modules.add(canonical(module))
        elif kind == "import_from_statement":
            module_node = node.child_by_field_name("module_name")
            if module_node is None or module_node.type == "relative_import":
                base = self._relative_base(module_node)  # module du projet, jamais une bibliothèque
            else:
                base = text(module_node)
                self.imported_modules.add(canonical(base))
            for child in node.children_by_field_name("name"):
                if child.type == "aliased_import":
                    name = text(child.child_by_field_name("name"))
                    alias = text(child.child_by_field_name("alias"))
                else:
                    name = alias = text(child)
                if base is None:
                    scope.bind(alias, Binding("other"))
                else:
                    scope.bind(alias, Binding("import", canonical(f"{base}.{name}")))
        elif kind in {"assignment", "named_expression"}:
            left = node.child_by_field_name("left") or node.child_by_field_name("name")
            right = node.child_by_field_name("right") or node.child_by_field_name("value")
            if left is None:
                return
            if left.type == "identifier":
                if right is not None:
                    scope.bind(text(left), Binding("value", node=right))
            elif (left.type == "attribute" and right is not None
                    and text(left.child_by_field_name("object")) == "self"):
                owner = self._enclosing_class(scope)
                if owner is not None:
                    owner.attributes.setdefault(text(left.child_by_field_name("attribute")), []).append(right)
            elif left.type == "subscript":
                # `options["verify_signature"] = True` : le dictionnaire n'est plus celui déclaré.
                owner_node = left.child_by_field_name("value")
                if owner_node is not None and owner_node.type == "identifier":
                    scope.bind(text(owner_node), Binding("other"))
            else:
                self._bind_targets(left, scope)
        elif kind in {"augmented_assignment", "for_statement", "for_in_clause"}:
            left = node.child_by_field_name("left")
            if left is not None:
                self._bind_targets(left, scope)
        elif kind == "as_pattern":
            alias_node = node.child_by_field_name("alias")
            if alias_node is not None:
                self._bind_targets(alias_node, scope)

    @staticmethod
    def _enclosing_class(scope: Scope) -> Scope | None:
        current: Scope | None = scope
        while current is not None and current.kind != "class_definition":
            current = current.parent
        return current

    def _bind_targets(self, node: Node, scope: Scope) -> None:
        if node.type == "identifier":
            scope.bind(text(node), Binding("other"))
        elif node.type in {"pattern_list", "tuple_pattern", "list_pattern", "as_pattern_target", "tuple"}:
            for child in node.named_children:
                self._bind_targets(child, scope)

    # ── interrogation ─────────────────────────────────────────────────────
    def parent(self, node: Node) -> Node | None:
        """Parent en O(1) (Tree-sitter le recalcule depuis la racine à chaque appel)."""
        found = self._parents.get(node.id)
        return found if found is not None else node.parent

    def imports_anything_from(self, *roots: str) -> bool:
        """Un nom importé désigne-t-il l'une de ces bibliothèques (directement ou par réexport) ?"""
        scopes = [self.module, *self._scopes.values()]
        return any(binding.kind == "import" and self.through_project(binding.fqn).split(".")[0] in roots
                   for scope in scopes for bindings in scope.bindings.values() for binding in bindings)

    def scope_of(self, node: Node) -> Scope:
        cached = self._scope_of_node.get(node.id)
        if cached is not None:
            return cached
        current = node.parent
        while current is not None:
            found = self._scopes.get(current.id)
            if found is not None:
                return found
            current = current.parent
        return self.module

    def lookup(self, name: str, scope: Scope) -> Binding | None:
        current: Scope | None = scope
        while current is not None:
            # Une portée de classe n'est pas visible depuis ses méthodes.
            if current is scope or current.kind != "class_definition":
                found = current.bindings.get(name)
                if found:
                    cached = current.merged.get(name)
                    if cached is None:
                        cached = current.merged[name] = self._merge(found)
                    return cached
            current = current.parent
        return None

    @staticmethod
    def _merge(bindings: list[Binding]) -> Binding:
        imports = [b for b in bindings if b.kind == "import"]
        if imports:
            # try/except autour d'un import : tous doivent désigner la même chose.
            same = len({b.fqn for b in imports}) == 1
            return imports[0] if same else Binding("other")
        if len(bindings) == 1 and bindings[0].kind == "param":
            return bindings[0]
        values = [b for b in bindings if b.kind == "value"]
        if len(values) == len(bindings) and len({text(b.node) for b in values}) == 1:
            return values[0]
        return Binding("other")

    def fqn(self, node: Node | None, depth: int = 0) -> str | None:
        """Nom pleinement qualifié, seulement s'il remonte à un import."""
        if node is None or depth > MAX_DEPTH:
            return None
        if node.type == "identifier":
            return self._identifier_fqn(node, depth)
        if node.type == "attribute":
            attribute = text(node.child_by_field_name("attribute"))
            owner = node.child_by_field_name("object")
            if owner is not None and owner.type == "identifier" and text(owner) == "self":
                return self._self_attribute_fqn(node, attribute, depth)
            base = self.fqn(owner, depth + 1)
            return None if base is None else self.through_project(canonical(f"{base}.{attribute}"))
        if node.type == "call":
            return self._call_fqn(node, depth)
        if node.type == "subscript":
            return self._subscript_fqn(node, depth)
        return None

    def _identifier_fqn(self, node: Node, depth: int) -> str | None:
        binding = self.lookup(text(node), self.scope_of(node))
        if binding is None:
            return None
        if binding.kind == "import":
            return self.through_project(binding.fqn)
        if binding.kind == "value" and binding.node is not None and binding.node.type in _FOLLOWED_VALUES:
            return self.fqn(binding.node, depth + 1)
        if binding.kind == "param":  # type annoté, ou fixture pytest du même nom
            annotation = binding.node if binding.node is not None else self.fixtures.get(binding.fqn)
            if annotation is not None and annotation.named_children:
                return INSTANCE_CLASSES.get(self.fqn(annotation.named_children[0], depth + 1) or "")
        return None

    def _self_attribute_fqn(self, node: Node, attribute: str, depth: int) -> str | None:
        owner = self._enclosing_class(self.scope_of(node))
        if owner is None:
            return None
        names = {self.fqn(value, depth + 1) for value in owner.attributes.get(attribute, [])}
        return names.pop() if len(names) == 1 else None

    def is_builtin(self, node: Node | None, *names: str) -> bool:
        """`getattr`, `exec`… à condition qu'aucune liaison locale ne les masque."""
        return (node is not None and node.type == "identifier" and text(node) in names
                and self.lookup(text(node), self.scope_of(node)) is None)

    def _call_fqn(self, node: Node, depth: int) -> str | None:
        """Appels qui désignent un module, un membre ou une instance connue."""
        function = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        args = [a for a in arguments.named_children if a.type != "comment"] if arguments is not None else []
        if self.is_builtin(function, "getattr") and len(args) >= 2:
            base, member = self.fqn(args[0], depth + 1), self.value(args[1], depth + 1)
            return canonical(f"{base}.{member}") if base and isinstance(member, str) else None
        if self.is_builtin(function, "__import__") and args:
            module = self.value(args[0], depth + 1)
            return canonical(module.split(".")[0]) if isinstance(module, str) else None
        target = self.fqn(function, depth + 1)
        if target == "importlib.import_module" and args:
            module = self.value(args[0], depth + 1)
            return canonical(module) if isinstance(module, str) else None
        return INSTANCE_CLASSES.get(target or "")

    def _subscript_fqn(self, node: Node, depth: int) -> str | None:
        """`TABLE["clé"]` quand TABLE est un dictionnaire littéral."""
        container = self.follow(node.child_by_field_name("value"))
        key = self.value(node.child_by_field_name("subscript"), depth + 1)
        if container is None or container.type != "dictionary" or not isinstance(key, str | int):
            return None
        for pair in container.named_children:
            if pair.type == "pair" and self.value(pair.child_by_field_name("key"), depth + 1) == key:
                return self.fqn(pair.child_by_field_name("value"), depth + 1)
        return None

    def follow(self, node: Node | None, depth: int = 0) -> Node | None:
        """Suit les affectations simples jusqu'à l'expression d'origine."""
        while node is not None and node.type == "identifier" and depth <= MAX_DEPTH:
            binding = self.lookup(text(node), self.scope_of(node))
            if binding is None or binding.kind != "value":
                break
            node, depth = binding.node, depth + 1
        return node

    def value(self, node: Node | None, depth: int = 0) -> Any:
        """Évalue une constante littérale. Retourne UNKNOWN sinon."""
        if node is None or depth > MAX_DEPTH:
            return UNKNOWN
        kind = node.type
        if kind == "integer":
            try:
                return int(text(node).replace("_", ""), 0)
            except ValueError:
                return UNKNOWN
        if kind == "string":
            if any(c.type == "interpolation" for c in node.named_children):
                return UNKNOWN
            content = "".join(
                text(c) for c in node.named_children if c.type == "string_content"
            )
            prefix = text(node.children[0]).lower() if node.children else ""
            return content.encode() if "b" in prefix else content
        if kind in {"true", "false"}:
            return kind == "true"
        if kind == "none":
            return None
        if kind in {"list", "tuple", "set"}:
            items = [self.value(c, depth + 1) for c in node.named_children if c.type != "comment"]
            return UNKNOWN if any(i is UNKNOWN for i in items) else items
        if kind == "dictionary":
            result = {}
            for pair in node.named_children:
                if pair.type != "pair":
                    continue
                key = self.value(pair.child_by_field_name("key"), depth + 1)
                if isinstance(key, str):
                    result[key] = self.value(pair.child_by_field_name("value"), depth + 1)
            return result
        if kind == "parenthesized_expression" and node.named_children:
            return self.value(node.named_children[0], depth + 1)
        if kind == "binary_operator":
            left = self.value(node.child_by_field_name("left"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            operator = text(node.child_by_field_name("operator"))
            if type(left) is int and type(right) is int and abs(left) < 2**32 and abs(right) < 2**32:
                if operator == "+":
                    return left + right
                if operator == "-":
                    return left - right
                if operator == "*":
                    return left * right
                if operator == "//" and right:
                    return left // right
                if operator == "<<" and 0 <= right < 32:
                    return left << right
            return UNKNOWN
        if kind == "identifier":
            binding = self.lookup(text(node), self.scope_of(node))
            if binding is None:
                return UNKNOWN
            if binding.kind == "value":
                return self.value(binding.node, depth + 1)
            if binding.kind == "import":
                return self.project_constant(binding.fqn)
        if kind == "attribute":
            fqn = self.fqn(node)
            return self.project_constant(fqn) if fqn else UNKNOWN
        return UNKNOWN

    # ── à travers les fichiers ────────────────────────────────────────────
    def _relative_base(self, module_node: Node | None) -> str | None:
        """`from ..a import b` -> « @paquet.a », seulement si le projet est connu."""
        if module_node is None or self.project is None:
            return None
        written = text(module_node)
        level = len(written) - len(written.lstrip("."))
        package = python_package_of(self.path, level)
        if package is None:
            return None
        rest = written[level:]
        return "@" + ".".join(part for part in (package, rest) if part)

    def _project_member(self, fqn: str) -> tuple[str, str] | None:
        if self.project is None or (not fqn.startswith("@") and fqn.split(".")[0] in LIBRARY_ROOTS):
            return None
        return self.project.split_python(fqn.lstrip("@"))

    def through_project(self, fqn: str) -> str:
        """Suit les réexports : `from outils import md5` où outils importe hashlib.md5."""
        found = self._project_member(fqn)
        if found is None or self.project is None:
            return fqn
        relative, name = found
        if not self.project.may_reexport_crypto(relative):
            return fqn
        return self.project.python_facts(relative).aliases.get(name, fqn)

    def project_constant(self, fqn: str) -> Any:
        found = self._project_member(fqn)
        if found is None or self.project is None:
            return UNKNOWN
        relative, name = found
        return self.project.python_facts(relative).constants.get(name, UNKNOWN)

    def parameter_values(self, node: Node | None) -> list[Any]:
        """Valeurs qu'un paramètre reçoit de ses appelants ; vide si une seule est inconnue."""
        target = self.follow(node)
        if target is None or target.type != "identifier" or self.project is None:
            return []
        scope: Scope | None = self.scope_of(target)
        name = text(target)
        while scope is not None and name not in scope.bindings:
            scope = scope.parent
        if scope is None or scope.kind != "function_definition" or scope.parent is not self.module:
            return []
        declared = self._parameters.get((id(scope), name))
        if declared is None:
            return []
        position, default = declared
        calls = self.project.python_calls(self.path, scope.name)
        values: list[Any] = []
        for arguments in calls or []:
            value = arguments.get(name, arguments.get(position, MISSING))
            if value is MISSING:
                value = self.value(default) if default is not None else UNKNOWN
            if value is UNKNOWN:
                return []
            if value not in values:
                values.append(value)
        return values

    def choices(self, node: Node | None) -> list[Any]:
        """Toutes les valeurs connues possibles d'une expression."""
        value = self.value(node)
        if value is not UNKNOWN:
            return [value]
        return self.parameter_values(node)
