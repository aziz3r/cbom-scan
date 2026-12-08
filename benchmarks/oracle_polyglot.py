#!/usr/bin/env python3
"""Rappel JavaScript/TypeScript et Java, contre un détecteur de référence indépendant.

Le détecteur de référence n'utilise ni Tree-sitter ni cbom-scan : une petite
analyse lexicale retire commentaires et contenus de chaînes, puis des motifs
cherchent les appels cryptographiques ligne par ligne. Un appel est « retrouvé »
si cbom-scan a signalé un actif sur la même ligne.

Il ne connaît que ses motifs et ne résout aucun import : il compte aussi les
fonctions maison de même nom, et ignore les appels cachés derrière un utilitaire
du projet. Chaque « manqué » doit être relu (voir REVIEW.md).

    python benchmarks/oracle_polyglot.py --repos <dossier> [--misses 40]
"""

import argparse
import random
import re
from collections import Counter
from pathlib import Path

from cbomscan.analyzers.java_analyzer import JavaAnalyzer
from cbomscan.analyzers.javascript_analyzer import JavaScriptAnalyzer
from cbomscan.discovery import iter_files
from cbomscan.models import Coverage
from cbomscan.project import Project
from cbomscan.scanner import SKIPPED_DIRS

COMMENTS_AND_STRINGS = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`", re.DOTALL)

JAVA_PATTERNS = [
    r"\b(MessageDigest|Cipher|KeyPairGenerator|KeyGenerator|Signature|Mac|KeyAgreement|SecretKeyFactory|SSLContext)"
    r"\s*\.\s*getInstance\s*\(",
    r"\bDigestUtils\s*\.\s*(md2|md5|sha\d*|sha3_\d+)\w*\s*\(",
    r"\bHashing\s*\.\s*(md5|sha\w*)\s*\(",
    r"\bnew\s+SecretKeySpec\s*\([^;]*,\s*\"(DES|DESede|RC4|ARCFOUR|Blowfish)\"",
]
JS_PATTERNS = [
    r"\b(createHash|createHmac|createCipher|createCipheriv|createDecipher|createDecipheriv|createSign|createVerify)\s*\(",
    r"\b(generateKeyPair|generateKeyPairSync|pbkdf2|pbkdf2Sync|createDiffieHellman|createECDH)\s*\(",
    r"\b(jwt|jsonwebtoken)\s*\.\s*(sign|verify)\s*\(",
    r"\b(CryptoJS|C)\s*\.\s*(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3|HmacMD5|HmacSHA1|HmacSHA256|HmacSHA512|PBKDF2)\s*\(",
    r"\b(CryptoJS|C)\s*\.\s*(AES|DES|TripleDES|RC4|RC4Drop|Blowfish)\s*\.\s*(encrypt|decrypt)\s*\(",
    r"\bsubtle\s*\.\s*(digest|generateKey|importKey)\s*\(",
]
LANGUAGES = {
    "Java": ({".java"}, [re.compile(p) for p in JAVA_PATTERNS]),
    "JavaScript": ({".js", ".mjs", ".cjs", ".ts"}, [re.compile(p) for p in JS_PATTERNS]),
}


def code_only(source: str) -> str:
    """Remplace commentaires et contenus de chaînes, en conservant les numéros de ligne."""
    def blank(match: re.Match[str]) -> str:
        token = match.group(0)
        newlines = "\n" * token.count("\n")
        if token.startswith("/"):
            return newlines
        # Les noms d'algorithme de SecretKeySpec sont les seules chaînes dont un motif a besoin.
        if token[1:-1] in {"DES", "DESede", "RC4", "ARCFOUR", "Blowfish"}:
            return token
        return token[0] + token[0] + newlines

    return COMMENTS_AND_STRINGS.sub(blank, source)


def measure(root: Path):
    analyzers = {"Java": JavaAnalyzer(), "JavaScript": JavaScriptAnalyzer()}
    stats: Counter[str] = Counter()
    misses = []
    project = Project({name: path for path, name in iter_files(root, [], Coverage())})
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if (not path.is_file() or path.is_symlink() or path.name.endswith(".min.js")
                or any(part in SKIPPED_DIRS for part in relative.parts[:-1])):
            continue
        for language, (suffixes, patterns) in LANGUAGES.items():
            if path.suffix not in suffixes:
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            assets = analyzers[language].inspect(source.encode(), relative.as_posix(), project=project).assets
            found = {a.line for a in assets}
            original = source.split("\n")
            for number, line in enumerate(code_only(source).split("\n"), 1):
                if any(p.search(line) for p in patterns):
                    stats["references"] += 1
                    if number in found or number - 1 in found:
                        stats["found"] += 1
                    else:
                        misses.append((relative.as_posix(), number, original[number - 1].strip()[:130]))
    return stats, misses


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--misses", type=int, default=0)
    arguments = parser.parse_args()
    total: Counter[str] = Counter()
    every = []
    print(f"{'dépôt':<20}{'références':>11}{'retrouvées':>12}{'rappel':>9}")
    for root in sorted(p for p in arguments.repos.iterdir() if p.is_dir()):
        stats, misses = measure(root)
        total += stats
        every += [(root.name, *m) for m in misses]
        rate = stats["found"] / stats["references"] if stats["references"] else 1
        print(f"{root.name:<20}{stats['references']:>11}{stats['found']:>12}{rate:>9.1%}")
    if total["references"]:
        print(f"\nTotal : {total['found']}/{total['references']} = {total['found'] / total['references']:.1%}")
    if arguments.misses and every:
        random.seed(2026)
        for name, path, line, text in random.sample(every, min(arguments.misses, len(every))):
            print(f"  [{name}] {path.split('/')[-1]}:{line} {text}")


if __name__ == "__main__":
    main()
