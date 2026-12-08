"""Certificats et clés présents dans le dépôt.

Invariant de sécurité : aucun octet d'une clé privée ne sort de ce module.
Seuls son type, sa taille et son état (chiffrée ou non) sont conservés.
"""

from __future__ import annotations

import datetime as dt
import re
import warnings
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)

from ..models import Asset

# La bibliothèque avertit à la lecture de formats anciens (DSA, FFDH, numéros de série
# négatifs, noms d'attributs hors norme). Ce sont précisément les objets qu'un
# inventaire doit lire : ces messages précis sont du bruit, les autres restent visibles.
_NOISY_WARNINGS = (r"Diffie-Hellman over finite fields", r"SSH DSA keys", r"Parsed a serial number",
                   r"Attribute's length must be", r"DSA is deprecated")


def silence_known_library_warnings() -> None:
    for message in _NOISY_WARNINGS:
        warnings.filterwarnings("ignore", message=f".*{message}.*")


silence_known_library_warnings()

PKI_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx"}
EXPIRY_WARNING_DAYS = 30

_PEM_RE = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+)-----(?:.*?)-----END \1-----", re.DOTALL
)
_CURVE_NAMES = {"secp192r1": "P-192", "secp224r1": "P-224", "secp256r1": "P-256",
                "secp384r1": "P-384", "secp521r1": "P-521"}
_SIG_HASHES = {"md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
               "sha384": "SHA-384", "sha512": "SHA-512"}


def describe_key(key: Any) -> dict[str, Any]:
    """Algorithme, taille et courbe d'une clé (publique ou privée)."""
    name = type(key).__name__
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return {"algorithm": "RSA", "key_size": key.key_size}
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return {"algorithm": "DSA", "key_size": key.key_size}
    if name.startswith("DH"):  # sans importer le module FFDH, déprécié
        return {"algorithm": "DH", "key_size": key.key_size}
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        curve = key.curve.name
        return {"algorithm": "EC", "key_size": key.curve.key_size,
                "curve": _CURVE_NAMES.get(curve, curve)}
    for classes, algorithm in (
        ((ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey), "Ed25519"),
        ((ed448.Ed448PublicKey, ed448.Ed448PrivateKey), "Ed448"),
        ((x25519.X25519PublicKey, x25519.X25519PrivateKey), "X25519"),
        ((x448.X448PublicKey, x448.X448PrivateKey), "X448"),
    ):
        if isinstance(key, classes):
            return {"algorithm": algorithm}
    match = re.match(r"(MLDSA|MLKEM)(\d+)", name)
    if match:
        family = "ML-DSA" if match.group(1) == "MLDSA" else "ML-KEM"
        return {"algorithm": f"{family}-{match.group(2)}"}
    return {"algorithm": "unknown"}


def certificate_assets(
    certificate: x509.Certificate, path: str, line: int, source: str = "file",
    now: dt.datetime | None = None,
) -> tuple[list[Asset], list[str]]:
    now = now or dt.datetime.now(dt.UTC)
    notes: list[str] = []
    try:
        info = describe_key(certificate.public_key())
    except Exception:  # type de clé non pris en charge par la bibliothèque
        info = {"algorithm": "unknown"}
    algorithm = info["algorithm"]
    if algorithm == "EC":
        algorithm = "ECDSA"

    flags: set[str] = set()
    if certificate.not_valid_after_utc < now:
        flags.add("expired")
    elif certificate.not_valid_after_utc - now < dt.timedelta(days=EXPIRY_WARNING_DAYS):
        flags.add("expires-soon")
    if algorithm == "unknown":
        flags.add("unresolved")

    try:
        signature_hash = certificate.signature_hash_algorithm
        signature_hash_name = _SIG_HASHES.get(signature_hash.name) if signature_hash else None
    except Exception:
        signature_hash_name = None
    self_signed = certificate.issuer == certificate.subject

    extra = {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "not_before": certificate.not_valid_before_utc.isoformat(),
        "not_after": certificate.not_valid_after_utc.isoformat(),
        "signature_oid": certificate.signature_algorithm_oid.dotted_string,
        "signature_hash": signature_hash_name,
        "self_signed": self_signed,
    }
    identity = certificate.fingerprint(certificate_hash()).hex()
    assets = [Asset(
        algorithm=algorithm, path=path, line=line, kind="certificate",
        key_size=info.get("key_size"), curve=info.get("curve"), usage="cert-signature",
        symbol="certificat X.509", source=source, flags=flags, extra=extra,
        context=identity,
    )]

    if signature_hash_name in {"MD5", "SHA-1"}:
        if self_signed:
            notes.append(
                f"{path} : certificat auto-signé avec {signature_hash_name} "
                "(la signature d'une racine de confiance n'est pas vérifiée par les clients)"
            )
        else:
            assets.append(Asset(
                algorithm=signature_hash_name, path=path, line=line, kind="algorithm",
                usage="cert-signature", symbol="signature du certificat", source=source,
                context=identity + ":signature",
            ))
    return assets, notes


def certificate_hash() -> hashes.SHA256:
    return hashes.SHA256()


def _private_key_asset(path: str, line: int, label: str, block: bytes) -> Asset:
    flags = {"private-key"}
    extra: dict[str, Any] = {"format": label}
    info: dict[str, Any] = {"algorithm": "unknown"}
    encrypted = b"ENCRYPTED" in block.split(b"\n", 3)[0] or b"Proc-Type: 4,ENCRYPTED" in block
    if not encrypted:
        loader = (
            serialization.load_ssh_private_key
            if label == "OPENSSH PRIVATE KEY"
            else serialization.load_pem_private_key
        )
        try:
            info = describe_key(loader(block, password=None))
        except TypeError:
            encrypted = True
        except Exception:
            extra["lecture"] = "format non reconnu"
    extra["encrypted"] = encrypted
    # L'empreinte ne dépend pas du contenu de la clé.
    return Asset(
        algorithm=info["algorithm"], path=path, line=line, kind="key",
        key_size=info.get("key_size"), curve=info.get("curve"), symbol="clé privée",
        source="file", flags=flags, extra=extra, context=f"private-key:{label}",
    )


def analyze_pki(data: bytes, path: str, suffix: str) -> tuple[list[Asset], list[str]]:
    assets: list[Asset] = []
    notes: list[str] = []

    if suffix in {".p12", ".pfx"}:
        assets.append(Asset(
            algorithm="unknown", path=path, line=1, kind="key", symbol="conteneur PKCS#12",
            source="file", flags={"private-key"}, extra={"format": "PKCS12", "encrypted": True},
            context="pkcs12",
        ))
        return assets, notes

    blocks = list(_PEM_RE.finditer(data))
    for match in blocks:
        label = match.group(1).decode()
        block = match.group(0)
        line = data.count(b"\n", 0, match.start()) + 1
        try:
            if label.endswith("PRIVATE KEY"):
                assets.append(_private_key_asset(path, line, label, block))
            elif label in {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"}:
                found, extra_notes = certificate_assets(x509.load_pem_x509_certificate(block), path, line)
                assets += found
                notes += extra_notes
            elif label in {"PUBLIC KEY", "RSA PUBLIC KEY"}:
                info = describe_key(serialization.load_pem_public_key(block))
                assets.append(Asset(
                    algorithm=info["algorithm"], path=path, line=line, kind="key",
                    key_size=info.get("key_size"), curve=info.get("curve"),
                    symbol="clé publique", source="file", context=f"public-key:{label}",
                ))
        except Exception as error:  # fichier abîmé : signalé, jamais ignoré en silence
            notes.append(f"{path}:{line} : bloc {label} illisible ({type(error).__name__})")

    if not blocks:
        if suffix == ".pub" and data.startswith((b"ssh-", b"ecdsa-")):
            try:
                info = describe_key(serialization.load_ssh_public_key(data.strip()))
                assets.append(Asset(
                    algorithm=info["algorithm"], path=path, line=1, kind="key",
                    key_size=info.get("key_size"), curve=info.get("curve"),
                    symbol="clé publique SSH", source="file", context="ssh-public-key",
                ))
            except Exception as error:
                notes.append(f"{path} : clé SSH illisible ({type(error).__name__})")
        elif suffix in {".der", ".crt", ".cer"}:
            try:
                found, extra_notes = certificate_assets(x509.load_der_x509_certificate(data), path, 1)
                assets += found
                notes += extra_notes
            except Exception:
                notes.append(f"{path} : ni PEM ni certificat DER lisible")
    return assets, notes
