"""Inventaire des bibliothèques cryptographiques déclarées par le projet.

Ce n'est pas une recherche de vulnérabilités : l'outil dit quelles bibliothèques
sont présentes et si leurs appels sont compris (`analysed`), en partie (`partial`)
ou pas du tout (`unsupported`).
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass

from defusedxml import ElementTree

ANALYSED, PARTIAL, UNSUPPORTED = "analysed", "partial", "unsupported"

CATALOG: dict[str, dict[str, str]] = {
    "pypi": {
        "cryptography": ANALYSED, "pycryptodome": ANALYSED, "pycryptodomex": ANALYSED, "pycrypto": ANALYSED,
        "pyjwt": ANALYSED, "python-jose": ANALYSED, "pyopenssl": PARTIAL, "bcrypt": ANALYSED, "argon2-cffi": ANALYSED,
        "requests": PARTIAL, "httpx": PARTIAL, "paramiko": PARTIAL, "pynacl": UNSUPPORTED, "m2crypto": UNSUPPORTED,
        "ecdsa": UNSUPPORTED, "rsa": UNSUPPORTED, "pyaes": UNSUPPORTED, "pydes": UNSUPPORTED,
        "liboqs-python": UNSUPPORTED,
        "tlslite-ng": UNSUPPORTED, "python-gnupg": UNSUPPORTED, "blake3": UNSUPPORTED, "passlib": UNSUPPORTED,
        "jwcrypto": UNSUPPORTED, "authlib": UNSUPPORTED, "itsdangerous": UNSUPPORTED, "scrypt": UNSUPPORTED,
    },
    "npm": {
        "jsonwebtoken": ANALYSED, "crypto-js": ANALYSED, "bcrypt": ANALYSED, "bcryptjs": ANALYSED, "argon2": ANALYSED,
        "jose": UNSUPPORTED, "node-forge": UNSUPPORTED, "elliptic": UNSUPPORTED, "tweetnacl": UNSUPPORTED,
        "libsodium-wrappers": UNSUPPORTED, "jsrsasign": UNSUPPORTED, "openpgp": UNSUPPORTED, "sjcl": UNSUPPORTED,
        "node-rsa": UNSUPPORTED, "@noble/hashes": UNSUPPORTED, "@noble/curves": UNSUPPORTED,
        "@noble/ciphers": UNSUPPORTED, "md5": UNSUPPORTED, "sha1": UNSUPPORTED, "js-sha256": UNSUPPORTED,
        "jsencrypt": UNSUPPORTED,
    },
    "maven": {
        "commons-codec:commons-codec": ANALYSED, "com.google.guava:guava": PARTIAL,
        "org.bouncycastle:bcprov-jdk18on": PARTIAL, "org.bouncycastle:bcprov-jdk15on": PARTIAL,
        "org.bouncycastle:bcpkix-jdk18on": PARTIAL, "io.jsonwebtoken:jjwt": UNSUPPORTED,
        "io.jsonwebtoken:jjwt-api": UNSUPPORTED, "com.auth0:java-jwt": UNSUPPORTED,
        "com.nimbusds:nimbus-jose-jwt": UNSUPPORTED, "org.jasypt:jasypt": UNSUPPORTED,
        "com.google.crypto.tink:tink": UNSUPPORTED,
        "org.springframework.security:spring-security-crypto": UNSUPPORTED,
    },
}


@dataclass(frozen=True)
class Dependency:
    name: str
    ecosystem: str
    status: str
    path: str
    version: str | None = None

    @property
    def purl(self) -> str:
        name = self.name.replace(":", "/") if self.ecosystem == "maven" else self.name.replace("@", "%40")
        return f"pkg:{self.ecosystem}/{name}" + (f"@{self.version}" if self.version else "")


def is_manifest(filename: str) -> bool:
    lower = filename.lower()
    return lower in {"pyproject.toml", "pipfile", "package.json", "pom.xml", "build.gradle", "build.gradle.kts",
                     "setup.cfg"} or (lower.startswith("requirements") and lower.endswith(".txt"))


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirement(line: str) -> tuple[str, str | None] | None:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:==\s*([A-Za-z0-9.!+*_-]+))?", line)
    return (_normalise(match.group(1)), match.group(2)) if match else None


def _pypi(filename: str, content: str) -> list[tuple[str, str | None]]:
    if filename.endswith(".txt") or filename == "setup.cfg":
        lines = content.splitlines()
        return [r for line in lines if not line.lstrip().startswith(("#", "-")) and (r := _requirement(line))]
    data = tomllib.loads(content)
    found: list[tuple[str, str | None]] = []
    project = data.get("project", {})
    optional = [line for group in project.get("optional-dependencies", {}).values() for line in group]
    for line in [*project.get("dependencies", []), *optional]:
        if requirement := _requirement(str(line)):
            found.append(requirement)
    tables = [data.get("packages", {}), data.get("dev-packages", {})]
    poetry = data.get("tool", {}).get("poetry", {})
    tables += [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    for table in tables:
        found += [(_normalise(name), None) for name in table]
    return found


def _npm(content: str) -> list[tuple[str, str | None]]:
    data = json.loads(content)
    found = []
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, version in (data.get(section) or {}).items():
            exact = version if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+[\w.-]*", version) else None
            found.append((name, exact))
    return found


def _maven(content: str) -> list[tuple[str, str | None]]:
    root = ElementTree.fromstring(content)
    found = []
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        values = {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in element}
        version = values.get("version")
        found.append((f"{values.get('groupId')}:{values.get('artifactId')}",
                      version if version and not version.startswith("$") else None))
    return found


def _gradle(content: str) -> list[tuple[str, str | None]]:
    pattern = r"""["']([\w.-]+:[\w.-]+)(?::([\w.+-]+))?["']"""
    return [(m.group(1), m.group(2)) for m in re.finditer(pattern, content)]


def parse(path: str, content: str) -> list[Dependency] | None:
    """Dépendances cryptographiques d'un fichier ; None s'il est illisible."""
    filename = path.rsplit("/", 1)[-1].lower()
    try:
        if filename == "package.json":
            ecosystem, found = "npm", _npm(content)
        elif filename == "pom.xml":
            ecosystem, found = "maven", _maven(content)
        elif filename.startswith("build.gradle"):
            ecosystem, found = "maven", _gradle(content)
        else:
            ecosystem, found = "pypi", _pypi(filename, content)
    except Exception:  # fichier malformé ou hostile : signalé comme illisible
        return None
    known = CATALOG[ecosystem]
    return [Dependency(name, ecosystem, known[name], path, version) for name, version in found if name in known]
