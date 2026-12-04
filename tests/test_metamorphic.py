"""Tests métamorphiques : réécrire un appel sans changer son sens ne change pas le verdict.

Chaque cas est une API réelle ; huit écritures différentes doivent produire
exactement les mêmes constats. Cela vérifie la résolution d'alias, des portées
et des constantes, sans dépendre d'un exemple précis.
"""

import itertools

import pytest

from conftest import ROOT  # noqa: F401

# (module importé, membre appelé, arguments, constats attendus)
CASES = [
    ("hashlib", "md5", "b'x'", [("MD5", "CR001")]),
    ("hashlib", "sha1", "b'x'", [("SHA-1", "CR002")]),
    ("hashlib", "sha256", "b'x'", [("SHA-256", "OK001")]),
    ("Crypto.Cipher.DES", "new", "k, 1", [("DES", "CR003")]),
    ("Crypto.Cipher.ARC4", "new", "k", [("RC4", "CR003")]),
    ("Crypto.Hash.MD5", "new", "b'x'", [("MD5", "CR001")]),
    ("Crypto.PublicKey.RSA", "generate", "1024", [("RSA", "CR005")]),
    ("Crypto.PublicKey.RSA", "generate", "4096", [("RSA", "PQ003")]),
    ("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key", "65537, 1024",
     [("RSA", "CR005")]),
    ("cryptography.hazmat.primitives.asymmetric.rsa", "generate_private_key", "65537, 3072",
     [("RSA", "PQ003")]),
    ("cryptography.hazmat.primitives.asymmetric.dsa", "generate_private_key", "1024", [("DSA", "CR005")]),
    ("cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey", "generate", "",
     [("Ed25519", "PQ002")]),
    ("cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA65PrivateKey", "generate", "",
     [("ML-DSA-65", "OK001")]),
    ("cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey", "generate", "",
     [("ML-KEM-768", "OK001")]),
    ("ssl", "_create_unverified_context", "", [("TLS-unverified", "CR008")]),
]


def split(module: str, member: str) -> tuple[str, str, str]:
    """Pour `a.b.C` + `m` : (paquet à importer, nom importé, chemin de l'appel)."""
    parts = module.split(".")
    if len(parts) == 1:
        return module, parts[0], f"{parts[0]}.{member}"
    return ".".join(parts[:-1]), parts[-1], f"{parts[-1]}.{member}"


def spellings(module: str, member: str, args: str) -> dict[str, str]:
    package, name, dotted = split(module, member)
    call = lambda target: f"{target}({args})"  # noqa: E731
    forms = {
        "import direct": (f"import {module}", call(f"{module}.{member}")) if package == module
        else (f"import {package}.{name}" if False else f"from {package} import {name}", call(dotted)),
        "alias de module": (f"from {package} import {name} as zz" if package != module
                            else f"import {module} as zz", call(f"zz.{member}")),
        "membre importé": (f"from {module} import {member}", call(member)),
        "membre aliasé": (f"from {module} import {member} as q", call("q")),
        "affectation intermédiaire": (f"from {module} import {member}\nbuilder = {member}", call("builder")),
    }
    result = {name_: f"{header}\n{body}\n" for name_, (header, body) in forms.items()}
    base_header, base_body = forms["membre importé"]
    result["dans une fonction"] = f"{base_header}\ndef f():\n    return {base_body}\n"
    result["dans une méthode"] = f"{base_header}\nclass C:\n    def m(self):\n        return {base_body}\n"
    result["commentaires et lignes vides"] = (
        f"# en-tête\n\n{base_header}  # import\n\n\n# avant\n{base_body}  # après\n\n")
    return result


def verdicts(analyze, code):
    return sorted((f.asset.algorithm, f.rule_id) for f in analyze(code))


@pytest.mark.parametrize("module, member, args, expected", CASES,
                         ids=[f"{c[0].rsplit('.', 1)[-1]}.{c[1]}({c[2]})" for c in CASES])
def test_every_spelling_gives_the_same_verdict(analyze, module, member, args, expected):
    for label, code in spellings(module, member, args).items():
        assert verdicts(analyze, code) == sorted(expected), f"écriture « {label} » :\n{code}"


@pytest.mark.parametrize("module, member, args, expected", CASES[:8],
                         ids=[f"{c[0].rsplit('.', 1)[-1]}.{c[1]}" for c in CASES[:8]])
def test_shadowing_hides_the_library(analyze, module, member, args, expected):
    """Un paramètre ou une fonction locale du même nom n'est pas la bibliothèque."""
    for code in (
        f"import {module.split('.')[0]}\ndef f({module.split('.')[0]}):\n    return {module}.{member}({args})\n",
        f"def {member}(*a):\n    return a\n{member}({args})\n",
        f"from monprojet import {member}\n{member}({args})\n",
    ):
        assert verdicts(analyze, code) == [], code


def test_line_numbers_follow_the_code(analyze):
    for shift in (0, 1, 7, 100):
        code = "\n" * shift + "import hashlib\nhashlib.md5(b'x')\n"
        assert [f.asset.line for f in analyze(code)] == [shift + 2]


def test_independent_calls_do_not_interfere(analyze):
    """Le résultat d'un fichier est l'union des résultats de ses instructions."""
    # Deux imports différents sous un même nom (« new ») rendent ce nom ambigu :
    # l'analyseur répond alors « inconnu » plutôt que de deviner. On évite donc les doublons.
    unique = list({mem: (m, mem, a) for m, mem, a, _ in CASES}.values())
    snippets = [spellings(m, mem, a)["membre importé"] for m, mem, a in unique[:6]]
    separate = sorted(itertools.chain.from_iterable(verdicts(analyze, s) for s in snippets))
    imports = "".join(s.split("\n", 1)[0] + "\n" for s in snippets)
    calls = "".join(s.split("\n", 1)[1] for s in snippets)
    assert verdicts(analyze, imports + calls) == separate


def test_ambiguous_names_are_never_guessed(analyze):
    """Limite documentée : deux liaisons différentes d'un même nom ne sont pas arbitrées."""
    code = ("from Crypto.Cipher.DES import new\nfrom Crypto.Cipher.ARC4 import new\nnew(k)\n")
    assert verdicts(analyze, code) == []
