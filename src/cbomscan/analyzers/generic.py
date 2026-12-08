"""Filet de sécurité pour les langages sans analyseur : recherche textuelle de noms.

Ce module ne comprend pas le code. Il retire les commentaires, puis cherche des
noms d'algorithmes risqués dans les identifiants et les chaînes sans espace. Chaque
résultat est « à vérifier » : il peut être faux, et un usage peut lui échapper
(nom construit, alias, bibliothèque qui ne nomme pas l'algorithme).
"""

from __future__ import annotations

import re

from ..models import Asset

MAX_LINES_PER_ALGORITHM = 5  # au-delà (tables, vecteurs de test), on donne le total
MAX_LINE_LENGTH = 2000

_SLASH = r"//[^\n]*|/\*.*?(?:\*/|\Z)"
_HASH = r"\#[^\n]*"
_COMMENTS = {
    "Ruby": rf"{_HASH}|^=begin\b.*?(?:^=end\b|\Z)",
    "PHP": rf"{_SLASH}|{_HASH}",
    "Perl": rf"{_HASH}|^=\w+.*?(?:^=cut\b|\Z)",
    "Elixir": _HASH,
    "PowerShell": rf"<\#.*?(?:\#>|\Z)|{_HASH}",
    "Lua": r"--\[\[.*?(?:\]\]|\Z)|--[^\n]*",
}
# Les chaînes sont reconnues avant les commentaires : « http://… » n'en ouvre pas un.
# Le guillemet fermant est facultatif pour que le temps reste linéaire.
_DOUBLE = r'"(?:\\.|[^"\\\n])*"?'
_SINGLE = r"'(?:\\.|[^'\\\n])*'?"
_CHARACTER = r"'(?:\\[^\n']{1,8}|[^'\\\n])'"  # Rust : « 'a » est une durée de vie, pas une chaîne
_BACKTICK = r"`[^`]*`?"

_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_WORD = re.compile(r"[A-Z]+\d*(?=[A-Z][a-z])|[A-Z]?[a-z]+\d*|[A-Z]+\d*|\d+")
# Noms que le découpage en mots casserait.
_COMPOUNDS = (
    # Les signatures post-quantiques ML-DSA et SLH-DSA ne sont pas du DSA.
    (re.compile(r"(?:ML|SLH|Ml|Slh|(?<![A-Za-z])(?:ml|slh))[-_]?(?:DSA|Dsa|dsa)"), " "),
    (re.compile(r"(?<![A-Za-z])des[-_]?ede3?(?![a-z])", re.I), " TripleDES "),  # DESede, des-ede3-cbc
    (re.compile(r"(?<![A-Za-z])des-(?=(?:cbc|ecb|cfb|ofb)\b)", re.I), " DES "),
    (re.compile(r"\bCRYPT_BLOWFISH\b"), " "),  # bcrypt en PHP : un hachage de mot de passe, pas Blowfish
    (re.compile(r"EC_?Diffie_?Hellman|ECDiffieHellman", re.I), " ECDH "),
    (re.compile(r"Diffie_?Hellman", re.I), " DH_KEY "),
    (re.compile(r"ECDsa|EC_DSA"), " ECDSA "),
    (re.compile(r"EdDSA|EdDsa"), " ED25519 "),
)
_SIMPLE = {
    "md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "rc2": "RC2", "rc4": "RC4", "arcfour": "RC4",
    "blowfish": "Blowfish", "3des": "3DES", "des3": "3DES", "desede": "3DES", "tripledes": "3DES",
    "rsa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA", "ecdh": "ECDH", "ed25519": "Ed25519", "ed448": "Ed448",
    "x25519": "X25519", "x448": "X448",
}
# « des » est un mot français courant : il faut un indice de chiffrement à côté.
_DES_NEIGHBOURS = {"algorithm", "cbc", "cfb", "cipher", "crypto", "ecb", "ede", "encrypt", "key", "mode",
                   "ofb", "provider", "set"}

# Constructions qu'un découpage en mots ne voit pas.
_PHRASES = (
    (re.compile(r"\bdes\.NewCipher\b"), "DES"),
    (re.compile(r"\bdes\.NewTripleDESCipher\b"), "3DES"),
    (re.compile(r"\bsha\.(?:New|Sum)\b"), "SHA-1"),
    (re.compile(r"(?<![A-Za-z])SSLv2(?!\d)"), "SSLv2"),
    (re.compile(r"(?<![A-Za-z])(?:SSLv3|VersionSSL30|SecurityProtocolType\.Ssl3)(?!\d)"), "SSLv3"),
    (re.compile(r"(?<![A-Za-z])(?:TLSv1(?:[._]0)?(?![._]?\d)|VersionTLS10\b|SecurityProtocolType\.Tls\b)"),
     "TLSv1.0"),
    (re.compile(r"(?<![A-Za-z])(?:TLSv1[._]1(?!\d)|VersionTLS11\b|SecurityProtocolType\.Tls11\b)"), "TLSv1.1"),
    (re.compile(
        r"InsecureSkipVerify\s*[:=]\s*true|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:,|=>)\s*(?:false|FALSE|0L?\b)"
        r"|\b(?:SSL_)?VERIFY_NONE\b|[\"']verify_peer(?:_name)?[\"']\s*=>\s*false"
        r"|danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true"), "TLS-unverified"),
)
# « SSL_OP_NO_TLSv1 » désactive le protocole : ce n'est pas un usage.
_DISABLING = re.compile(r"(?:NO_|No|\bdisable\w*\W+)$", re.I)


# « mode != VERIFY_NONE » teste la valeur : rien n'est désactivé ici.
_COMPARING = re.compile(r"(?:[=!]=|\bwhen|\bcase)\s*[\w:.]*$")
_AFTER_COMPARING = re.compile(r"\s*[=!]=")


def _code_only(content: str, language: str) -> str:
    """Remplace les commentaires par des blancs, en gardant la numérotation des lignes."""
    comments = _COMMENTS.get(language, _SLASH)
    single = _CHARACTER if language == "Rust" else _SINGLE
    tokens = re.compile(rf"(?P<text>{_DOUBLE}|{single}|{_BACKTICK})|(?P<comment>{comments})", re.S | re.M)
    return tokens.sub(lambda m: m.group("text") or "\n" * m.group("comment").count("\n") + " ", content)


def _prose(line: str) -> str:
    """Retire les chaînes qui ressemblent à une phrase (elles contiennent une espace)."""
    return re.sub(rf"{_DOUBLE}|{_SINGLE}", lambda m: " " if " " in m.group(0).strip("\"'") else m.group(0), line)


def _names(line: str) -> list[tuple[str, str]]:
    """[(algorithme, nom repéré)] dans une ligne sans commentaire ni phrase."""
    found: list[tuple[str, str]] = []
    for pattern, algorithm in _PHRASES:
        for match in pattern.finditer(line):
            before = line[max(0, match.start() - 40):match.start()]
            if _DISABLING.search(before):
                continue
            compared = _COMPARING.search(before) or _AFTER_COMPARING.match(line, match.end())
            if algorithm == "TLS-unverified" and compared:
                continue
            found.append((algorithm, match.group(0)))
    for pattern, replacement in _COMPOUNDS:
        line = pattern.sub(replacement, line)
    line = re.sub(r"\b3[Dd][Ee][Ss]\b", " TripleDES ", line)  # un identifiant ne commence pas par un chiffre
    for identifier in _IDENTIFIER.findall(line):
        words = _WORD.findall(identifier)
        lowered = [w.lower() for w in words]
        for index, word in enumerate(lowered):
            around = set(lowered[max(0, index - 1):index] + lowered[index + 1:index + 2])
            if word == "des":
                if "triple" in lowered or "ede3" in around:
                    found.append(("3DES", identifier))
                elif identifier == "DES" or around & _DES_NEIGHBOURS:
                    found.append(("DES", identifier))
            elif word == "sha" and lowered[index + 1:index + 2] == ["1"]:
                found.append(("SHA-1", identifier))
            elif word == "dh" and identifier == "DH_KEY":
                found.append(("DH", "DiffieHellman"))
            elif word in _SIMPLE:
                found.append((_SIMPLE[word], identifier))
    return found


def inspect(content: str, path: str, language: str) -> list[Asset]:
    original = content.split("\n")
    seen: dict[str, list[tuple[int, str]]] = {}
    for number, line in enumerate(_code_only(content, language).split("\n"), 1):
        if len(line) > MAX_LINE_LENGTH:  # code minifié ou données
            continue
        reported: set[str] = set()
        for algorithm, name in _names(_prose(line)):
            if algorithm not in reported:
                reported.add(algorithm)
                seen.setdefault(algorithm, []).append((number, name))

    assets: list[Asset] = []
    for algorithm, places in seen.items():
        for position, (number, name) in enumerate(places[:MAX_LINES_PER_ALGORITHM]):
            symbol = f"« {name[:60]} » repéré dans du {language}"
            if position == MAX_LINES_PER_ALGORITHM - 1 and len(places) > MAX_LINES_PER_ALGORITHM:
                symbol += f" ({len(places)} lignes au total)"
            assets.append(Asset(
                algorithm=algorithm, path=path, line=number, symbol=symbol, confidence="low", flags={"textual"},
                context=" ".join(original[number - 1].split())[:300]))
    return sorted(assets, key=lambda a: (a.line, a.algorithm))
