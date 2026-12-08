"""Croiser les observations d'exécution avec l'analyse statique."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..analyzers.common import hash_name
from ..analyzers.javascript_analyzer import JWT_CURVES, JWT_FAMILIES, NODE_CURVES, parse_cipher
from ..models import Asset
from ..policy import catalog


class RuntimeError_(ValueError):
    pass


def load(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("tool") != "cbom-trace" or data.get("format") != 1:
            raise RuntimeError_(f"fichier d'exécution non reconnu : {path}")
        events = [e for e in data["events"] if isinstance(e, dict)
                  and isinstance(e.get("path"), str) and isinstance(e.get("line"), int)]
        return events
    except RuntimeError_:
        raise
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        raise RuntimeError_(f"fichier d'exécution illisible ({path}) : {error}") from error


def _known(name: str) -> str | None:
    return next((key for key in catalog() if key.lower() == name.lower()), None)


def to_asset(event: dict[str, Any]) -> Asset | None:
    """Traduit un événement en fait, avec les mêmes noms que l'analyse statique."""
    raw = str(event.get("algorithm", ""))
    api = str(event.get("api", ""))
    size = event.get("key_size") if isinstance(event.get("key_size"), int) else None
    common: dict[str, Any] = {"path": event["path"], "line": event["line"], "source": "runtime",
                              "symbol": f"exécuté : {api}", "context": f"runtime:{api}:{raw}"}
    curve = event.get("curve")
    if isinstance(curve, str):
        curve, bits = NODE_CURVES.get(curve.lower(), (curve, size))
        common["curve"], size = curve, bits
    if raw == "PBKDF2":
        digest = hash_name(str(event.get("hash", "")))
        iterations = event.get("iterations")
        minimum = {"SHA-1": 1_300_000, "SHA-512": 210_000}.get(digest or "", 600_000)
        flags = {"low-iterations"} if isinstance(iterations, int) and iterations < minimum else set()
        return Asset("PBKDF2", usage="kdf", flags=flags, **common)
    if raw == "HMAC":
        digest = hash_name(str(event.get("hash", "")))
        return Asset(f"HMAC-{digest}" if digest else "HMAC", usage="mac", **common)
    if raw == "JWT":
        name = str(event.get("jwt_algorithm", "")).upper()
        if name == "NONE":
            return Asset("JWT-none", usage="signature", **common)
        family = JWT_FAMILIES.get(name[:2])
        if family == "HMAC":
            return Asset(f"HMAC-SHA-{name[2:]}", usage="mac", **common)
        common.setdefault("curve", JWT_CURVES.get(name))
        return Asset(family or "unknown", usage="signature", **common)
    if raw == "cipher":
        parsed = parse_cipher(str(event.get("cipher", "")))
        if parsed is None:
            return Asset("unknown", usage="encryption", **common)
        return Asset(parsed[0], key_size=parsed[1], mode=parsed[2], usage="encryption", **common)
    service = str(event.get("service", ""))
    if service:  # Java : un service demandé à un fournisseur JCA
        from ..analyzers.java_analyzer import CIPHERS, KEY_ALGORITHMS

        upper = raw.upper()
        if service == "Cipher":
            parts = upper.split("/")
            cipher = "RSA" if parts[0] == "RSA" else CIPHERS.get(parts[0].split("_")[0])
            if cipher is None:
                return None
            mode = parts[1] if len(parts) > 1 and cipher != "RSA" else None
            return Asset(cipher, mode=mode, usage="encryption", **common)
        if service == "Mac":
            digest = hash_name(upper.removeprefix("HMAC"))
            return Asset(f"HMAC-{digest}" if digest else "HMAC", usage="mac", **common)
        if service == "MessageDigest":
            digest = hash_name(raw)
            return Asset(digest, **common) if digest else None
        if service == "KeyGenerator":
            secret = CIPHERS.get(upper)
            return Asset(secret, key_size=size, usage="encryption", **common) if secret else None
        if service in {"KeyPairGenerator", "KeyAgreement", "Signature"}:
            family = upper.split("WITH")[-1] if "WITH" in upper else upper
            if family in KEY_ALGORITHMS:
                algorithm, usage = KEY_ALGORITHMS[family]
                return Asset(algorithm, key_size=size, usage="signature" if service == "Signature" else usage, **common)
            return Asset("ECDSA", usage="signature", **common) if family == "ECDSA" else None
        return None
    if api == "TLS" or raw.startswith(("TLSv", "SSLv")):
        version = {"TLSv1": "TLSv1.0"}.get(raw, raw)
        return Asset(version, kind="protocol", **common) if _known(version) else None
    mode = event.get("mode") if isinstance(event.get("mode"), str) else None
    cipher_names = {"tripledes": "3DES", "des3": "3DES", "arc4": "RC4", "arc2": "RC2",
                    "chacha20_poly1305": "ChaCha20-Poly1305"}
    found = hash_name(raw) or cipher_names.get(raw.lower()) or _known(raw) or _known(raw.replace("_", "-"))
    if found is None:
        return Asset("unknown", **common)
    usage = str(event.get("usage") or ("non-security" if event.get("security") == "no" else "unknown"))
    if found in {"RSA", "DSA", "DH"} or "curve" in common:
        return Asset(found, key_size=size, usage=usage, **common)
    if found in {"AES", "DES", "3DES", "RC4", "Blowfish", "RC2"}:
        return Asset(found, key_size=size if found == "AES" else None, mode=mode.upper() if mode else None,
                     usage="encryption", **common)
    return Asset(found, usage=usage, **common)


def family(algorithm: str) -> str:
    return {"EC": "EC", "ECDSA": "EC", "ECDH": "EC"}.get(algorithm, algorithm)


def _adds_precision(static: Asset, observed: Asset) -> bool:
    """L'exécution connaît un paramètre que la lecture du code n'a pas pu établir."""
    if static.algorithm in {"RSA", "DSA", "DH"} and static.key_size is None and observed.key_size is not None:
        return True
    return static.key_size is not None and observed.key_size is not None and static.key_size != observed.key_size


def merge(static: list[Asset], observed: list[Asset]) -> tuple[list[Asset], dict[str, int]]:
    """Marque les actifs statiques confirmés ; retourne ceux que seul le dynamique a précisés.

    Les actifs statiques « inconnu » que l'exécution a identifiés au même endroit
    reçoivent le drapeau `resolved-at-runtime`.
    """
    by_place: dict[tuple[str, int], list[Asset]] = {}
    for asset in static:
        by_place.setdefault((asset.path, asset.line), []).append(asset)
    # Le condensat qu'un HMAC construit en interne n'est pas un second usage.
    inside_hmac = {(a.path, a.line, a.algorithm.removeprefix("HMAC-"))
                   for a in observed if a.algorithm.startswith("HMAC-")}
    only_runtime: list[Asset] = []
    seen: set[tuple[Any, ...]] = set()
    kept = [a for a in observed if (a.path, a.line, a.algorithm) not in inside_hmac]
    for event in kept:
        matched = False
        # Un appel écrit sur plusieurs lignes est rapporté à l'une d'elles par l'interpréteur.
        for offset in (0, -1, 1, -2, 2, -3, 3):
            candidates = by_place.get((event.path, event.line + offset), [])
            for asset in candidates:
                if family(asset.algorithm) == family(event.algorithm) and not _adds_precision(asset, event):
                    asset.flags.add("confirmed-at-runtime")
                    matched = True
            for asset in candidates:
                if asset.algorithm == "unknown" or (_adds_precision(asset, event) \
                        and family(asset.algorithm) == family(event.algorithm)):
                    asset.flags.add("resolved-at-runtime")
            if candidates:
                break
        key = (event.path, event.line, event.algorithm, event.key_size, event.mode)
        if not matched and key not in seen:
            seen.add(key)
            only_runtime.append(event)
    confirmed = sum("confirmed-at-runtime" in a.flags for a in static)
    resolved = sum("resolved-at-runtime" in a.flags for a in static)
    executed = confirmed + resolved
    return only_runtime, {"observed": len(kept), "confirmed": confirmed, "only_runtime": len(only_runtime),
                          "resolved": resolved,
                          "not_executed": max(0, sum(a.source == "code" for a in static) - executed)}
