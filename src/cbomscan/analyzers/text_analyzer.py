"""Secrets et réglages TLS lisibles dans n'importe quel fichier texte.

Le contenu d'une clé détectée n'est jamais conservé : seuls son emplacement et
son type le sont.
"""

from __future__ import annotations

import re

from ..models import Asset

# Un en-tête seul (dans une documentation ou un test) ne suffit pas : il faut un corps.
_EMBEDDED_KEY = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----"
    r"(?:\\r|\\n|[\s\"'+,`])*(?:Proc-Type[^\n]*\n(?:DEK-Info[^\n]*\n)?\s*)?"
    r"[A-Za-z0-9+/=]{40,}")

_PROTOCOL_LINE = re.compile(r"^\s*(?:ssl_protocols|SSLProtocol|ssl_min_protocol_version|ssl-min-ver|MinProtocol)\b"
                            r"[\s=]+([^#;\n]+)", re.I)
_CIPHER_LINE = re.compile(r"^\s*(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers)\b[\s=]+([^#;\n]+)", re.I)
_ENV_VERIFY = re.compile(r"^\s*(?:export\s+|-\s*)?(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY|GIT_SSL_NO_VERIFY)"
                         r"\s*[:=]\s*[\"']?(0|false|true|1)\b", re.I)
_PROTOCOLS = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLSv1.0", "tlsv1.0": "TLSv1.0", "tlsv1.1": "TLSv1.1"}
_WEAK_CIPHERS = {"RC4": "RC4", "3DES": "3DES", "DES-CBC3": "3DES", "DES-CBC": "DES", "NULL": "DES"}

CONFIG_SUFFIXES = {".conf", ".cnf", ".cfg", ".ini", ".properties", ".yml", ".yaml", ".toml", ".env",
                   ".sh", ".xml", ".json", ".tf", ".service"}
CONFIG_NAMES = {"dockerfile", ".env", "haproxy.cfg", "nginx.conf"}


MAX_KEYS_PER_FILE = 5


def embedded_keys(content: str, path: str) -> list[Asset]:
    matches = list(_EMBEDDED_KEY.finditer(content))
    assets: list[Asset] = []
    line, position = 1, 0
    for match in matches[:MAX_KEYS_PER_FILE]:
        line += content.count("\n", position, match.start())  # depuis la clé précédente : coût linéaire
        position = match.start()
        assets.append(Asset(
            algorithm="unknown", path=path, line=line, kind="key", symbol="clé privée écrite dans le fichier",
            source="file", flags={"private-key"}, extra={"format": match.group(1)},
            context=f"embedded-key:{match.group(1)}"))
    if len(matches) > MAX_KEYS_PER_FILE:  # fichiers de vecteurs de test : des milliers de clés
        assets[-1].symbol = f"clés privées écrites dans le fichier ({len(matches)} au total)"
    return assets


def configuration(content: str, path: str) -> list[Asset]:
    assets: list[Asset] = []

    def emit(algorithm: str, line: int, kind: str, symbol: str, usage: str = "unknown") -> None:
        assets.append(Asset(algorithm=algorithm, path=path, line=line, kind=kind, symbol=symbol, usage=usage,
                            source="file", context=f"config:{symbol}:{algorithm}"))

    for number, line in enumerate(content.split("\n"), 1):
        if len(line) > 2000 or line.lstrip().startswith(("#", "//", ";")):
            continue
        if match := _PROTOCOL_LINE.match(line):
            for token in re.split(r"[\s,\"']+", match.group(1)):
                if token.startswith(("-", "!")):  # Apache : « -TLSv1 » désactive
                    continue
                if name := _PROTOCOLS.get(token.lstrip("+").lower()):
                    emit(name, number, "protocol", "configuration TLS")
        elif match := _CIPHER_LINE.match(line):
            for token in re.split(r"[:\s,\"']+", match.group(1).upper()):
                if token.startswith(("!", "-")):
                    continue
                for needle, algorithm in _WEAK_CIPHERS.items():
                    if needle in token:
                        emit(algorithm, number, "protocol", "suite TLS configurée", "encryption")
                        break
        elif match := _ENV_VERIFY.match(line):
            variable, value = match.group(1).upper(), match.group(2).lower()
            disabled = value in ({"1", "true"} if variable == "GIT_SSL_NO_VERIFY" else {"0", "false"})
            if disabled:
                emit("TLS-unverified", number, "config", variable)
    return assets
