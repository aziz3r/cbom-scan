#!/usr/bin/env python3
"""Rappel sur du code réel, mesuré contre un détecteur de référence indépendant.

Le détecteur de référence n'utilise ni Tree-sitter ni aucune partie de cbom-scan :
il passe par le module `tokenize` de la bibliothèque standard, retire commentaires
et chaînes de caractères, puis cherche des motifs d'appels cryptographiques sur
chaque *ligne logique*. Un appel est « retrouvé » si cbom-scan a signalé un actif
dans la même ligne logique.

Limites à lire avant de citer un chiffre :
- le détecteur de référence est plus large que cbom-scan et produit des faux
  positifs (une fonction maison nommée `sha256(` par exemple) : le rappel mesuré est
  donc un plancher, pas une valeur exacte ;
- il ne connaît que les motifs écrits ci-dessous ;
- chaque « manqué » doit être relu à la main pour savoir s'il s'agit d'une vraie
  lacune ou de bruit (voir REVIEW.md).

    python benchmarks/oracle_recall.py --repos /chemin [--misses 40]
"""

import argparse
import io
import random
import re
import tokenize
from collections import Counter, defaultdict
from pathlib import Path

from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.scanner import SKIPPED_DIRS

HASH_NAMES = r"md5|md4|sha1|sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs]|shake_\d+"
PATTERNS = {
    "hachage": [rf"\bhashlib\.({HASH_NAMES})\s*\(", r"\bhashlib\.(new|file_digest|pbkdf2_hmac|scrypt)\s*\(",
                r"\b(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+|SHAKE\d+|BLAKE2[bs])\.new\s*\(",
                r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_\d+|BLAKE2[bs])\s*\("],
    "chiffrement": [r"\b(AES|DES|DES3|ARC2|ARC4|Blowfish|CAST|ChaCha20|ChaCha20_Poly1305)\.new\s*\(",
                    r"\b(AESGCM|AESCCM|ChaCha20Poly1305|Fernet)\s*\(",
                    r"\balgorithms\.(AES|TripleDES|ARC4|Blowfish|CAST5|Camellia|ChaCha20|IDEA|SEED)\s*\(",
                    r"\bCipher\s*\(\s*algorithms\."],
    "clé publique": [r"\b(RSA|DSA|ECC)\.generate\s*\(", r"\b(rsa|dsa|dh|ec)\.generate_(private_key|parameters)\s*\(",
                     r"\b(Ed25519|Ed448|X25519|X448|MLKEM\d+|MLDSA\d+)(Private|Public)Key\.\w+\s*\(",
                     r"\bec\.(ECDSA|ECDH)\s*\("],
    "dérivation et MAC": [r"\b(PBKDF2HMAC|PBKDF2|Scrypt|scrypt|HKDF|HKDFExpand|Argon2id)\s*\(",
                          r"\b(hmac|HMAC)\.(new|HMAC|digest)\s*\(", r"\bhmac\.HMAC\s*\("],
    "jeton": [r"\bjwt\.(encode|decode)\s*\("],
    "TLS et aléa": [r"\bverify\s*=\s*False", r"\bCERT_NONE\b", r"\bPROTOCOL_(SSLv\d|TLSv1)\b",
                    r"\b_create_unverified_context\b", r"\bTLSVersion\.(SSLv3|TLSv1|TLSv1_1)\b",
                    r"\b(SSLv2|SSLv3|TLSv1|TLSv1_1)_METHOD\b"],
}
COMPILED = {cat: [re.compile(p) for p in patterns] for cat, patterns in PATTERNS.items()}
DEFINITION = re.compile(r"^\s*(def|class)\s")


def logical_lines(source: str):
    """(première ligne, dernière ligne, texte sans commentaires ni chaînes)."""
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return
    parts: list[str] = []
    start = None
    for token in tokens:
        if token.type in {tokenize.COMMENT, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING}:
            continue
        if token.type == tokenize.NEWLINE or token.type == tokenize.ENDMARKER:
            if parts:
                yield start, token.start[0], " ".join(parts)
            parts, start = [], None
            continue
        if start is None:
            start = token.start[0]
        parts.append('""' if token.type == tokenize.STRING else token.string)


def tidy(text: str) -> str:
    """`a . b ( c )` -> `a.b(c)` : les motifs ne dépendent pas de l'espacement."""
    return re.sub(r"\s*([.(])\s*", r"\1", text)


def python_files(root: Path):
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if path.is_symlink() or any(part in SKIPPED_DIRS for part in relative.parts[:-1]):
            continue
        yield path, relative.as_posix()


def measure(root: Path):
    analyzer = PythonAnalyzer()
    stats = defaultdict(lambda: [0, 0])  # catégorie -> [références, retrouvées]
    misses = []
    for path, relative in python_files(root):
        try:
            source = path.read_text(encoding="utf-8", errors="replace")
            data = source.encode()
        except OSError:
            continue
        assets, _ = analyzer.analyze(data, relative)
        found_lines = {a.line for a in assets}
        lines = source.split("\n")
        for first, last, text in logical_lines(source):
            if DEFINITION.match(lines[first - 1]):
                continue  # `def sha256(` n'est pas un appel
            code = tidy(text)
            for category, patterns in COMPILED.items():
                if any(p.search(code) for p in patterns):
                    stats[category][0] += 1
                    if any(first <= line <= last for line in found_lines):
                        stats[category][1] += 1
                    else:
                        misses.append((category, relative, first, lines[first - 1].strip()[:120]))
                    break
    return stats, misses


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--names", nargs="*")
    parser.add_argument("--misses", type=int, default=0, help="afficher N manqués tirés au hasard")
    arguments = parser.parse_args()
    names = arguments.names or sorted(p.name for p in arguments.repos.iterdir() if p.is_dir())

    total = Counter()
    all_misses = []
    print(f"{'dépôt':<14}{'références':>11}{'retrouvées':>12}{'rappel':>9}")
    for name in names:
        stats, misses = measure(arguments.repos / name)
        reference = sum(v[0] for v in stats.values())
        found = sum(v[1] for v in stats.values())
        print(f"{name:<14}{reference:>11}{found:>12}{(found / reference if reference else 1):>9.1%}")
        for category, (ref, hit) in stats.items():
            total[category + "|ref"] += ref
            total[category + "|hit"] += hit
        all_misses += [(name, *m) for m in misses]
    print("\nPar catégorie (tous dépôts) :")
    for category in COMPILED:
        ref, hit = total[category + "|ref"], total[category + "|hit"]
        print(f"  {category:<20}{ref:>7}{hit:>8}{(hit / ref if ref else 1):>9.1%}")
    reference = sum(v for k, v in total.items() if k.endswith("|ref"))
    found = sum(v for k, v in total.items() if k.endswith("|hit"))
    print(f"\nTotal : {found}/{reference} = {found / reference:.1%}")
    if arguments.misses:
        random.seed(2026)
        print(f"\n{min(arguments.misses, len(all_misses))} manqués tirés au hasard (graine 2026) :")
        for name, category, path, line, code in random.sample(all_misses, min(arguments.misses, len(all_misses))):
            print(f"  [{name}] {path}:{line} ({category}) {code}")


if __name__ == "__main__":
    main()
