"""Scripts shell et instructions `RUN` : on lit des commandes et leurs options, pas des mots.

Les variables affectées à une valeur littérale sont suivies. Une commande construite
à l'exécution (`eval`, valeur venant de l'extérieur) n'est pas résolue.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from typing import Any

from ..models import Analysis, Asset
from ..project import Project
from .common import hash_name
from .javascript_analyzer import NODE_CURVES, parse_cipher

_SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", ";;", "|&"}
_PREFIXES = {"sudo", "env", "exec", "time", "nohup", "command", "then", "do", "else", "if", "while", "!", "{",
             "RUN", "xargs"}
_ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)=(.*)", re.S)
_VARIABLE = re.compile(r"\$\{?([A-Za-z_]\w*)\}?")
_OLD_TLS = {"-ssl3": "SSLv3", "-tls1": "TLSv1.0", "-tls1_1": "TLSv1.1", "--sslv3": "SSLv3",
            "--tlsv1": "TLSv1.0", "--tlsv1.0": "TLSv1.0", "--tlsv1.1": "TLSv1.1"}
MAX_LINE = 5000


def _logical_lines(content: str) -> Iterator[tuple[int, str]]:
    pending, start = "", 0
    for number, line in enumerate(content.split("\n"), 1):
        start = start or number
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        yield start, pending + line
        pending, start = "", 0
    if pending:
        yield start, pending


def _tokens(line: str) -> list[str]:
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:  # guillemet ouvert sur plusieurs lignes
        return []


def commands(content: str) -> Iterator[tuple[int, list[str]]]:
    """(ligne, [programme, argument…]) avec les variables littérales remplacées."""
    variables: dict[str, str] = {}
    for number, line in _logical_lines(content):
        if len(line) > MAX_LINE:
            continue
        current: list[str] = []
        for token in [*_tokens(line), ";"]:
            if token not in _SEPARATORS:
                current.append(_VARIABLE.sub(lambda m: variables.get(m.group(1), m.group(0)), token))
                continue
            while current and (current[0] in _PREFIXES or current[0] == "export" or _ASSIGNMENT.fullmatch(current[0])):
                found = _ASSIGNMENT.fullmatch(current.pop(0))
                if found and "$" not in found.group(2):
                    variables[found.group(1)] = found.group(2)
            if current:
                yield number, current
            current = []


Found = list[tuple[str, dict[str, Any]]]


def _value(arguments: list[str], flag: str) -> str | None:
    if flag in arguments[:-1]:
        return arguments[arguments.index(flag) + 1]
    return None


def _size(text: str | None) -> int | None:
    return int(text) if text and text.isdigit() else None


def _key(algorithm: str, size: int | None, usage: str = "unknown") -> tuple[str, dict[str, Any]]:
    return algorithm, {"key_size": size, "usage": usage}


def _openssl(arguments: list[str]) -> Found:
    if not arguments:
        return []
    command, options = arguments[0], arguments[1:]
    found: Found = [(_OLD_TLS[o], {"kind": "protocol"}) for o in options
                    if command in {"s_client", "s_server"} and o in _OLD_TLS]
    if command in {"dgst", "x509", "req", "ca", "cms", "smime"}:
        for option in options:
            if option.startswith("-") and (digest := hash_name(option[1:])):
                found.append((digest, {"usage": "unknown"}))
    if digest := hash_name(command):
        found.append((digest, {}))
    ciphers = [o[1:] for o in options if o.startswith("-")] if command == "enc" else [command]
    for name in ciphers:
        if parsed := parse_cipher({"des3": "des-ede3-cbc", "bf": "bf-cbc", "des": "des-cbc"}.get(name, name)):
            found.append((parsed[0], {"key_size": parsed[1], "mode": parsed[2], "usage": "encryption"}))
    if command == "genrsa":
        sizes = [o for o in options if o.isdigit()]
        found.append(_key("RSA", _size(sizes[-1]) if sizes else 2048))
    if command == "genpkey" and (algorithm := (_value(options, "-algorithm") or "").upper()) in {"RSA", "DSA", "DH"}:
        bits = next((o.split(":")[1] for o in options if o.startswith(f"{algorithm.lower()}_") and ":" in o), None)
        found.append(_key(algorithm, _size(bits)))
    if command == "req" and (new := _value(options, "-newkey")) and new.lower().startswith("rsa"):
        found.append(_key("RSA", _size(new.partition(":")[2])))
    if command == "ecparam" and (group := _value(options, "-name")):
        curve, strength = NODE_CURVES.get(group.lower(), (group, None))
        found.append(("EC", {"curve": curve, "key_size": strength}))
    if command == "passwd" and "-1" in options:
        found.append(("MD5", {"usage": "password-hash"}))
    return found


def _unverified(arguments: list[str], program: str) -> bool:
    if program == "curl":
        return any(a == "--insecure" or (a.startswith("-") and not a.startswith("--") and "k" in a) for a in arguments)
    if program == "wget":
        return "--no-check-certificate" in arguments
    if program == "git":
        text = " ".join(arguments).lower()
        return "http.sslverify=false" in text or "http.sslverify false" in text
    return False


def _inspect(words: list[str]) -> Found:
    program, arguments = words[0].rsplit("/", 1)[-1], words[1:]
    if program == "openssl":
        return _openssl(arguments)
    if program in {"md5sum", "md5"}:
        return [("MD5", {"usage": "fingerprint"})]
    if program == "sha1sum" or (program == "shasum" and (_value(arguments, "-a") or "1") == "1"):
        return [("SHA-1", {"usage": "fingerprint"})]
    found: Found = []
    if _unverified(arguments, program):
        found.append(("TLS-unverified", {"kind": "config"}))
    if program == "curl":
        found += [(_OLD_TLS[a], {"kind": "protocol"}) for a in arguments if a in _OLD_TLS]
    if program == "ssh-keygen" and (kind := (_value(arguments, "-t") or "").lower()):
        names = {"rsa": "RSA", "dsa": "DSA", "ecdsa": "ECDSA", "ed25519": "Ed25519"}
        if kind in names:
            found.append(_key(names[kind], _size(_value(arguments, "-b")), "signature"))
    return found


class ShellAnalyzer:
    def inspect(self, source: bytes, path: str, *, project: Project | None = None) -> Analysis:
        content = source.decode("utf-8", "replace")
        lines = content.split("\n")
        assets = [
            Asset(algorithm=algorithm, path=path, line=number, symbol=" ".join(words[:2])[:80],
                  context=" ".join(lines[number - 1].split())[:300], **details)
            for number, words in commands(content)
            for algorithm, details in _inspect(words)
        ]
        return Analysis(assets, False)
