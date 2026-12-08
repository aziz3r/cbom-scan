#!/usr/bin/env python3
"""Comparer notre CBOM à celui d'un autre outil (CBOMkit) sur le même code.

Attention : CBOMkit exclut les fichiers de test par défaut ; --skip-tests compare le même périmètre.
Ce que l'autre trouve et pas nous est un **oubli probable**, à relire à la main :
l'autre outil peut aussi se tromper, et ce que ni l'un ni l'autre ne voit reste
invisible. La comparaison porte sur (fichier, ligne ± 2, famille d'algorithme).

    python benchmarks/compare_cbomkit.py --ours cbom.json --theirs cbom-cbomkit.json --root projet [--show 20]
"""

import argparse
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

TOLERANCE = 2
TEST_FILE = re.compile(r"(^|/)(tests?|SelfTest)/|(^|/)test_[^/]*$|Tests?\.java$")
SOURCES = (".py", ".java")  # les langages que les deux outils analysent
# Ordre significatif : le plus précis d'abord.
FAMILIES = (
    ("HMAC", r"HMAC"), ("PBKDF2", r"PBKDF"), ("scrypt", r"SCRYPT"), ("HKDF", r"HKDF"), ("bcrypt", r"BCRYPT"),
    ("3DES", r"3DES|TRIPLEDES|DESEDE"), ("ML-KEM", r"MLKEM|KYBER"), ("ML-DSA", r"MLDSA|DILITHIUM"),
    ("ECC", r"ECDSA|ECDH|^EC($|P\d|SECP)|SECP\d"), ("Ed25519", r"ED25519|EDDSA"), ("Ed448", r"ED448"),
    ("X25519", r"X25519"), ("X448", r"X448"), ("RSA", r"RSA"), ("DSA", r"^DSA"), ("DH", r"^DH|DIFFIE|FFDH"),
    ("AES", r"AES|FERNET"), ("DES", r"^DES"), ("RC4", r"RC4|ARC4"), ("RC2", r"RC2"), ("Blowfish", r"BLOWFISH"),
    ("ChaCha20", r"CHACHA"), ("Camellia", r"CAMELLIA"), ("MD5", r"MD5"), ("MD4", r"MD4"),
    ("SHA-1", r"^SHA1(?!\d)|^SHA$"),
    ("SHA-3", r"SHA3(224|256|384|512)|^SHA3$|SHAKE|KECCAK"),  # « SHA384 » n'est pas du SHA-3
    ("SHA-2", r"SHA(224|256|384|512)|^SHA2"),
    ("BLAKE2", r"BLAKE"), ("TLS", r"^TLS|^SSL"),
)


def family(name: str) -> str | None:
    compact = re.sub(r"[^A-Z0-9]", "", name.upper())
    return next((label for label, pattern in FAMILIES if re.search(pattern, compact)), None)


def occurrences(path: Path, root: Path) -> tuple[set[tuple[str, int, str]], Counter]:
    """{(fichier relatif, ligne, famille)} et les noms qu'on n'a pas su classer."""
    document = json.loads(path.read_text(encoding="utf-8"))
    found, unknown = set(), Counter()
    for component in document.get("components", []):
        if component.get("type") != "cryptographic-asset":
            continue
        places = component.get("evidence", {}).get("occurrences", [])
        label = family(component.get("name", ""))
        for place in places:
            location = str(place.get("location", ""))
            parts = Path(location).parts
            # Les chemins peuvent être absolus ou préfixés : on garde le plus long suffixe existant.
            relative = next(("/".join(parts[i:]) for i in range(len(parts)) if (root / Path(*parts[i:])).is_file()
                             and not Path(*parts[i:]).is_absolute()), None)
            if relative is None or not relative.endswith(SOURCES):
                continue
            if label is None:
                unknown[component.get("name", "")] += 1
                continue
            found.add((relative, int(place.get("line") or 0), label))
    return found, unknown


def unmatched(these: set, those: set) -> list:
    index = defaultdict(set)
    for path, line, label in those:
        index[path, label].add(line)
    return sorted(item for item in these
                  if not any(abs(item[1] - line) <= TOLERANCE for line in index[item[0], item[2]]))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ours", type=Path, required=True)
    parser.add_argument("--theirs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True, help="dossier analysé par les deux")
    parser.add_argument("--show", type=int, default=0, help="N manques probables à relire")
    parser.add_argument("--skip-tests", action="store_true", help="écarter les fichiers de test")
    arguments = parser.parse_args()
    ours, _ = occurrences(arguments.ours, arguments.root)
    theirs, unclassified = occurrences(arguments.theirs, arguments.root)
    if arguments.skip_tests:
        ours = {item for item in ours if not TEST_FILE.search(item[0])}
        theirs = {item for item in theirs if not TEST_FILE.search(item[0])}
    missed, extra = unmatched(theirs, ours), unmatched(ours, theirs)
    for extension in SOURCES:
        count = {name: sum(i[0].endswith(extension) for i in items)
                 for name, items in (("theirs", theirs), ("missed", missed), ("ours", ours), ("extra", extra))}
        if count["theirs"] or count["ours"]:
            shared = count["theirs"] - count["missed"]
            rate = f"{shared / count['theirs']:.1%}" if count["theirs"] else "-"
            print(f"{extension:<6} CBOMkit : {count['theirs']:>5}, retrouvés par nous : {shared:>5} ({rate}) | "
                  f"nous : {count['ours']:>5}, dont absents de CBOMkit : {count['extra']}")
    print("manques probables par famille :", dict(Counter(i[2] for i in missed).most_common()))
    if unclassified:
        print("noms de CBOMkit non classés (ignorés) :", dict(unclassified.most_common(10)))
    if arguments.show and missed:
        random.seed(2026)
        for path, line, label in random.sample(missed, min(arguments.show, len(missed))):
            lines = (arguments.root / path).read_text(encoding="utf-8", errors="replace").split("\n")
            code = lines[line - 1].strip()[:100] if 0 < line <= len(lines) else ""
            print(f"  {label:<9} {path}:{line} | {code}")


if __name__ == "__main__":
    main()
