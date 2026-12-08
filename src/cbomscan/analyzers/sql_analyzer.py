"""SQL : appels de fonctions cryptographiques (MySQL, PostgreSQL/pgcrypto, SQL Server).

Les commentaires et le texte entre apostrophes sont écartés avant de chercher les
appels ; les arguments sont découpés en suivant les parenthèses.
"""

from __future__ import annotations

import bisect
import re
from typing import Any

from ..models import Analysis, Asset
from ..project import Project
from .common import PASSWORD_RE, hash_name
from .javascript_analyzer import parse_cipher

# Le guillemet fermant est facultatif : le temps reste linéaire.
_TOKENS = re.compile(r"(?P<string>'(?:''|\\.|[^'\\])*'?)|(?P<comment>--[^\n]*|/\*.*?(?:\*/|\Z))", re.S)
_CALL = re.compile(r"(?<![\w.])(?:[A-Za-z_]\w*\.)?(md5|sha1|sha|sha2|sha224|sha256|sha384|sha512|des_encrypt|"
                   r"des_decrypt|aes_encrypt|aes_decrypt|hashbytes|digest|hmac|gen_salt|encrypt|encrypt_iv|"
                   r"decrypt|decrypt_iv)\s*\(", re.I)
_DECLARATION = re.compile(r"\b(function|procedure|table|into|index)\s+$", re.I)
MAX_ARGUMENTS = 4000


def _mask(content: str) -> tuple[str, str]:
    """(sans commentaires, sans commentaires ni texte) : mêmes positions que l'original."""

    def blank(text: str) -> str:
        return re.sub(r"[^\n]", " ", text)

    plain = _TOKENS.sub(lambda m: blank(m.group("comment")) if m.group("comment") else m.group(0), content)
    code = _TOKENS.sub(lambda m: blank(m.group(0)), content)
    return plain, code


def _arguments(plain: str, code: str, start: int) -> list[str]:
    depth, begin, found = 0, start, []
    for index in range(start, min(len(code), start + MAX_ARGUMENTS)):
        character = code[index]
        if character == "(":
            depth += 1
        elif character == ")" and depth:
            depth -= 1
        elif character in ",)" and not depth:
            found.append(plain[begin:index].strip())
            begin = index + 1
            if character == ")":
                break
    return found


def _literal(argument: str) -> str | None:
    found = re.fullmatch(r"N?'([^']*)'(?:::\w+)?", argument, re.I)
    return found.group(1) if found else None


def _judge(name: str, arguments: list[str]) -> list[tuple[str, dict[str, Any]]]:
    usage = "password-hash" if arguments and PASSWORD_RE.search(arguments[0]) else "unknown"
    if name in {"md5", "sha1", "sha", "sha224", "sha256", "sha384", "sha512"}:
        return [(hash_name("sha1" if name == "sha" else name) or "unknown", {"usage": usage})]
    if name == "sha2":
        bits = arguments[1] if len(arguments) > 1 else ""
        digest = hash_name(f"sha{'256' if bits == '0' else bits}")
        return [(digest, {"usage": usage})] if digest else []
    if name in {"des_encrypt", "des_decrypt"}:
        return [("3DES", {"usage": "encryption"})]
    if name in {"aes_encrypt", "aes_decrypt"}:
        return [("AES", {"usage": "encryption"})]
    if name == "hashbytes" and (algorithm := _literal(arguments[0] if arguments else "")):
        digest = hash_name(algorithm.replace("SHA2_", "SHA"))
        return [(digest, {})] if digest else []
    if name in {"digest", "hmac"} and (algorithm := _literal(arguments[-1] if len(arguments) > 1 else "")):
        digest = hash_name(algorithm)
        if digest is None:
            return []
        return [(f"HMAC-{digest}", {"usage": "mac"})] if name == "hmac" else [(digest, {"usage": usage})]
    if name == "gen_salt" and (scheme := _literal(arguments[0] if arguments else "")):
        names = {"md5": "MD5", "des": "DES", "xdes": "DES", "bf": "bcrypt"}
        algorithm = names.get(scheme.lower())
        return [(algorithm, {"usage": "password-hash"})] if algorithm else []
    if name in {"encrypt", "encrypt_iv", "decrypt", "decrypt_iv"} and len(arguments) > 2:
        spec = _literal(arguments[-1])
        if spec:
            cipher, _, mode = spec.lower().split("/")[0].partition("-")
            parsed = parse_cipher({"bf": "bf-cbc", "3des": "des-ede3-cbc", "des": "des-cbc"}.get(cipher, ""))
            algorithm = parsed[0] if parsed else "AES" if cipher == "aes" else None
            if algorithm:
                return [(algorithm, {"mode": (mode or "cbc").upper(), "usage": "encryption"})]
    return []


class SqlAnalyzer:
    def inspect(self, source: bytes, path: str, *, project: Project | None = None) -> Analysis:
        content = source.decode("utf-8", "replace")
        plain, code = _mask(content)
        starts = [0, *[m.end() for m in re.finditer("\n", content)]]
        lines = content.split("\n")
        assets: list[Asset] = []
        for match in _CALL.finditer(code):
            if _DECLARATION.search(code[max(0, match.start() - 30):match.start()]):
                continue
            name = match.group(1).lower()
            number = bisect.bisect_right(starts, match.start())
            for algorithm, details in _judge(name, _arguments(plain, code, match.end())):
                assets.append(Asset(algorithm=algorithm, path=path, line=number, symbol=f"SQL {name}()",
                                    context=" ".join(lines[number - 1].split())[:300], **details))
        return Analysis(assets, False)
