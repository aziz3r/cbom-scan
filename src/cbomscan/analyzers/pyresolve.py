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

UNKNOWN = object()  # valeur qu'on ne sait pas évaluer

MAX_DEPTH = 8
# CPython refuse plus de 200 niveaux de parenthèses : au-delà, ce n'est pas du code
# exécutable, mais un fichier fabriqué pour ralentir l'analyse.
MAX_TREE_DEPTH = 1000


class TreeTooDeep(ValueError):
    pass
_SCOPE_NODES = {"function_definition", "class_definition", "lambda"}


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
    kind: str  # import | value | other
    fqn: str = ""
    node: Node | None = None


class Scope:
    def __init__(self, parent: Scope | None, kind: str, name: str = ""):
        self.parent = parent
        self.kind = kind
        self.name = name
        self.bindings: dict[str, list[Binding]] = {}
        self.merged: dict[str, Binding] = {}  # rempli après la collecte, jamais avant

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
    def __init__(self, root: Node):
        self.module = Scope(None, "module")
        self._scopes: dict[int, Scope] = {root.id: self.module}
        # Portée de chaque nœud, calculée une fois. Remonter les parents un à un
        # coûte O(profondeur) par nœud avec Tree-sitter : sans cache, des appels
        # imbriqués f(f(f(...))) deviennent cubiques.
        self._scope_of_node: dict[int, Scope] = {root.id: self.module}
        self._parents: dict[int, Node] = {}
        self.imported_modules: set[str] = set()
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
            for child in node.named_children:
                self._parents[child.id] = node
            if node.type in _SCOPE_NODES:
                name = text(node.child_by_field_name("name"))
                if name:
                    current.bind(name, Binding("other"))
                inner = Scope(current, node.type, name)
                self._scopes[node.id] = inner
                self._bind_parameters(node.child_by_field_name("parameters"), inner)
            else:
                self._bind_statement(node, current)
            stack.extend((c, inner, depth + 1) for c in reversed(node.named_children))

    def _bind_parameters(self, params: Node | None, scope: Scope) -> None:
        if params is None:
            return
        for param in params.named_children:
            target: Node | None = param
            if param.type in {"default_parameter", "typed_default_parameter"}:
                target = param.child_by_field_name("name")
            elif param.type in {"typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"}:
                target = param.named_children[0] if param.named_children else None
            if target is not None and target.type == "identifier":
                scope.bind(text(target), Binding("other"))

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
                base = None  # import relatif : module du projet, pas une bibliothèque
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
        values = [b for b in bindings if b.kind == "value"]
        if len(values) == len(bindings) and len({text(b.node) for b in values}) == 1:
            return values[0]
        return Binding("other")

    def fqn(self, node: Node | None, depth: int = 0) -> str | None:
        """Nom pleinement qualifié, seulement s'il remonte à un import."""
        if node is None or depth > MAX_DEPTH:
            return None
        if node.type == "identifier":
            binding = self.lookup(text(node), self.scope_of(node))
            if binding is None:
                return None
            if binding.kind == "import":
                return binding.fqn
            node_type = binding.node.type if binding.node is not None else ""
            if binding.kind == "value" and node_type in {"identifier", "attribute"}:
                return self.fqn(binding.node, depth + 1)
            return None
        if node.type == "attribute":
            base = self.fqn(node.child_by_field_name("object"), depth + 1)
            if base is None:
                return None
            return canonical(f"{base}.{text(node.child_by_field_name('attribute'))}")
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
            if binding is not None and binding.kind == "value":
                return self.value(binding.node, depth + 1)
        return UNKNOWN
