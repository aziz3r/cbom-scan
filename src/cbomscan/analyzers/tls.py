"""Inspection TLS d'un point d'accès réseau (option --tls).

N'analysez que des serveurs que vous possédez ou êtes autorisé à tester.

Les versions anciennes et les suites sont testées avec des ClientHello écrits à
la main : le résultat ne dépend donc pas de ce que l'OpenSSL local autorise.
Seul le début de la négociation est lu ; aucune donnée applicative n'est
envoyée.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
from typing import Any

from cryptography import x509

from ..models import Asset
from .pki import certificate_assets

SSL3, TLS10, TLS11, TLS12 = 0x0300, 0x0301, 0x0302, 0x0303
VERSION_NAMES = {SSL3: "SSLv3", TLS10: "TLSv1.0", TLS11: "TLSv1.1", TLS12: "TLSv1.2"}

SUITES = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
}

_TARGET_RE = re.compile(r"^(?:\[(?P<v6>[0-9A-Fa-f:]+)\]|(?P<host>[A-Za-z0-9][A-Za-z0-9._-]*))(?::(?P<port>\d{1,5}))?$")


def parse_target(value: str) -> tuple[str, int]:
    """Accepte hôte, hôte:port, [ipv6]:port ou https://hôte[:port]."""
    cleaned = value.strip()
    if "://" in cleaned:
        scheme, _, cleaned = cleaned.partition("://")
        if scheme.lower() not in {"https", "tls"}:
            raise ValueError(f"schéma non pris en charge : {scheme}")
    cleaned = cleaned.split("/", 1)[0]
    match = _TARGET_RE.match(cleaned)
    if not match:
        raise ValueError(f"cible TLS invalide : {value!r}")
    port = int(match.group("port") or 443)
    if not 0 < port < 65536:
        raise ValueError(f"port invalide : {port}")
    return match.group("v6") or match.group("host"), port


def build_client_hello(host: str, version: int, suites: list[int]) -> bytes:
    def extension(kind: int, body: bytes) -> bytes:
        return struct.pack("!HH", kind, len(body)) + body

    extensions = b""
    if not re.match(r"^[\d.]+$|:", host):  # pas de SNI pour une adresse IP
        name = host.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        extensions += extension(0, struct.pack("!H", len(entry)) + entry)
    groups = struct.pack("!5H", 0x001D, 0x0017, 0x0018, 0x0019, 0x0100)
    extensions += extension(10, struct.pack("!H", len(groups)) + groups)
    extensions += extension(11, b"\x01\x00")
    if version >= TLS12:
        algorithms = struct.pack("!9H", 0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
                                 0x0806, 0x0401, 0x0501, 0x0201)
        extensions += extension(13, struct.pack("!H", len(algorithms)) + algorithms)
    extensions += extension(0xFF01, b"\x00")

    cipher_bytes = b"".join(struct.pack("!H", s) for s in suites)
    body = (
        struct.pack("!H", version) + os.urandom(32) + b"\x00"
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes + b"\x01\x00"
    )
    if version > SSL3:
        body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record_version = SSL3 if version == SSL3 else TLS10
    return b"\x16" + struct.pack("!HH", record_version, len(handshake)) + handshake


def _read_exact(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connexion fermée")
        data += chunk
    return data


def probe(host: str, port: int, version: int, suites: list[int], timeout: float) -> int | None:
    """Suite choisie si le serveur accepte exactement `version`, sinon None.

    Lève OSError si la connexion TCP échoue : « non testé » n'est pas « refusé ».
    """
    with socket.create_connection((host, port), timeout=timeout) as connection:
        connection.sendall(build_client_hello(host, version, suites))
        try:
            header = _read_exact(connection, 5)
            kind, _, length = struct.unpack("!BHH", header)
            if kind != 0x16 or length > 18_000:
                return None  # alerte ou réponse non TLS
            payload = _read_exact(connection, length)
        except (TimeoutError, ConnectionError):
            return None
    if len(payload) < 39 or payload[0] != 0x02:
        return None
    server_version = struct.unpack("!H", payload[4:6])[0]
    if server_version != version:
        return None
    offset = 38
    offset += 1 + payload[offset]  # identifiant de session
    if offset + 2 > len(payload):
        return None
    suite = struct.unpack("!H", payload[offset : offset + 2])[0]
    return suite if suite in suites else None


def enumerate_suites(host: str, port: int, version: int, timeout: float) -> list[int]:
    remaining = list(SUITES)
    accepted: list[int] = []
    while remaining:
        suite = probe(host, port, version, remaining, timeout)
        if suite is None:
            break
        accepted.append(suite)
        remaining.remove(suite)
    return accepted


def _handshake(
    host: str, port: int, timeout: float, verify: bool,
) -> tuple[str | None, tuple[str, str, int] | None, bytes | None]:
    context = ssl.create_default_context()
    if not verify:
        # Nécessaire pour inventorier un certificat même invalide. La confiance
        # est contrôlée séparément et signalée.
        # cbom-scan: ignore[CR008] reason="inventaire de certificats invalides, confiance vérifiée ensuite"
        context.check_hostname = False
        # cbom-scan: ignore[CR008] reason="inventaire de certificats invalides, confiance vérifiée ensuite"
        context.verify_mode = ssl.CERT_NONE
    with (socket.create_connection((host, port), timeout=timeout) as raw,
          context.wrap_socket(raw, server_hostname=host) as secured):
        return secured.version(), secured.cipher(), secured.getpeercert(binary_form=True)


def negotiated_group(host: str, port: int, timeout: float) -> str | None:
    """Groupe d'échange de clés, lu via la commande openssl si elle existe."""
    binary = shutil.which("openssl")
    if binary is None:
        return None
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    command = [binary, "s_client", "-connect", address]
    if ":" not in host and not re.match(r"^[\d.]+$", host):
        command += ["-servername", host]
    try:
        # Binaire résolu par shutil.which ; la cible a été validée par parse_target et ne peut
        # pas commencer par « - » (voir test_openssl_command_never_receives_an_option_as_host).
        result = subprocess.run(command, input=b"Q\n", capture_output=True, timeout=timeout + 5)  # noqa: S603
    except (subprocess.TimeoutExpired, OSError):
        return None
    output = result.stdout.decode("utf-8", "replace")
    for pattern in (r"Negotiated TLS1\.3 group:\s*(\S+)", r"(?:Server|Peer) Temp Key:\s*([^,\n]+)(?:,\s*([^,\n]+))?"):
        match = re.search(pattern, output)
        if match and "NULL" not in match.group(1):
            if match.lastindex == 2 and match.group(1).strip() == "ECDH" and match.group(2):
                return match.group(2).strip()
            return match.group(1).strip()
    return None


def _group_asset(group: str, location: str) -> Asset:
    upper = group.upper()
    common: dict[str, Any] = {
        "path": location, "line": 0, "kind": "protocol", "usage": "key-establishment",
        "symbol": f"groupe négocié {group}", "source": "network", "context": f"group:{group}"}
    if "MLKEM" in upper:
        if upper == "X25519MLKEM768":
            return Asset(algorithm="X25519MLKEM768", **common)
        return Asset(algorithm="ML-KEM-1024" if "1024" in upper else "ML-KEM-768", **common)
    if upper == "X25519":
        return Asset(algorithm="X25519", **common)
    if upper == "X448":
        return Asset(algorithm="X448", **common)
    if upper.startswith(("DH", "FFDHE")):
        return Asset(algorithm="DH", **common)
    return Asset(algorithm="ECDH", **common)


def _suite_assets(code: int, location: str) -> list[Asset]:
    name = SUITES[code]
    common: dict[str, Any] = {
        "path": location, "line": 0, "kind": "protocol", "source": "network",
        "symbol": name, "context": f"suite:{name}", "extra": {"cipher_suite": name}}
    assets: list[Asset] = []
    if "RC4" in name:
        assets.append(Asset(algorithm="RC4", usage="encryption", **common))
    elif "3DES" in name:
        assets.append(Asset(algorithm="3DES", usage="encryption", **common))
    elif "_DES_" in name:
        assets.append(Asset(algorithm="DES", usage="encryption", **common))
    elif "_CBC_" in name:
        size = 256 if "AES_256" in name else 128
        assets.append(Asset(algorithm="AES", key_size=size, mode="CBC", usage="encryption", **common))
    if name.startswith("TLS_RSA_"):
        # Échange de clés RSA statique : pas de confidentialité persistante.
        assets.append(Asset(algorithm="RSA", usage="key-establishment", **common))
    return assets


def _grouped_suite_assets(codes: list[int], location: str) -> list[Asset]:
    """Une alerte par faiblesse, pas une par suite : sinon le score est faussé."""
    groups: dict[tuple[Any, ...], Asset] = {}
    for code in codes:
        for asset in _suite_assets(code, location):
            key = (asset.algorithm, asset.key_size, asset.mode, asset.usage)
            if key not in groups:
                asset.extra = {"cipher_suites": []}
                groups[key] = asset
            groups[key].extra["cipher_suites"].append(SUITES[code])
    for (algorithm, size, mode, usage), asset in groups.items():
        names = asset.extra["cipher_suites"]
        asset.symbol = f"{len(names)} suite(s) acceptée(s), dont {names[0]}"
        asset.context = f"suites:{algorithm}:{size}:{mode}:{usage}"
    return list(groups.values())


def inspect(target: str, timeout: float = 5.0) -> tuple[list[Asset], list[str], list[str]]:
    """Retourne (actifs, notes, erreurs)."""
    assets: list[Asset] = []
    notes: list[str] = []
    errors: list[str] = []
    try:
        host, port = parse_target(target)
    except ValueError as error:
        return [], [], [str(error)]
    location = f"{host}:{port}"

    try:
        socket.create_connection((host, port), timeout=timeout).close()
    except OSError as error:
        return [], [], [f"{location} injoignable : {error}"]

    def protocol(version: str, **extra: Any) -> Asset:
        return Asset(algorithm=version, path=location, line=0, kind="protocol", source="network",
                     symbol="version acceptée", context=f"version:{version}", extra=extra)

    legacy_suites: set[int] = set()
    for version in (SSL3, TLS10, TLS11):
        try:
            suite = probe(host, port, version, list(SUITES), timeout)
        except OSError as error:
            errors.append(f"{location} : {VERSION_NAMES[version]} non testé ({error})")
            continue
        if suite is not None:
            assets.append(protocol(VERSION_NAMES[version]))
            legacy_suites.add(suite)

    tls12: list[int] = []
    try:
        tls12 = enumerate_suites(host, port, TLS12, timeout)
    except OSError as error:
        errors.append(f"{location} : énumération TLS 1.2 interrompue ({error})")
    if tls12:
        assets.append(protocol("TLSv1.2", accepted_suites=[SUITES[s] for s in tls12]))
    assets += _grouped_suite_assets(sorted(set(tls12) | legacy_suites), location)

    try:
        negotiated, cipher, der = _handshake(host, port, timeout, verify=False)
        if negotiated == "TLSv1.3" and cipher is not None:
            assets.append(protocol("TLSv1.3", accepted_suites=[cipher[0]]))
            notes.append(f"{location} : TLS 1.3, suite négociée {cipher[0]} (suites 1.3 non énumérées)")
        if der:
            found, extra_notes = certificate_assets(
                x509.load_der_x509_certificate(der), location, 0, source="network")
            assets += found
            notes += extra_notes
        try:
            _handshake(host, port, timeout, verify=True)
        except ssl.SSLCertVerificationError as error:
            notes.append(f"{location} : certificat non approuvé par ce poste ({error.verify_message})")
    except (OSError, ssl.SSLError) as error:
        errors.append(f"{location} : négociation moderne impossible avec l'OpenSSL local ({error})")

    group = negotiated_group(host, port, timeout)
    if group:
        assets.append(_group_asset(group, location))
    else:
        notes.append(f"{location} : groupe d'échange de clés non déterminé (commande openssl requise)")

    if not assets:
        errors.append(f"{location} : aucune réponse TLS exploitable")
    return assets, notes, errors
