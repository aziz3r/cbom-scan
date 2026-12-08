"""Services de clés (AWS, Azure, Google) et modules matériels (PKCS#11), en Python.

On lit l'algorithme demandé dans le code. La configuration réelle de la clé, chez le
fournisseur ou dans le module, n'est pas consultée.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from ..models import Asset
from .common import hash_name
from .pyast import dotted, imports, parse

_CURVES = {"P256": ("P-256", 256), "P384": ("P-384", 384), "P521": ("P-521", 521),
           "SECG_P256K1": ("secp256k1", 256), "SECP256K1": ("secp256k1", 256)}
_AWS_KEYWORDS = {"KeySpec", "CustomerMasterKeySpec", "KeyPairSpec", "SigningAlgorithm", "EncryptionAlgorithm",
                 "MacAlgorithm"}
Found = list[tuple[str, dict[str, Any]]]


def named(name: str, usage: str = "unknown") -> Found:
    """« RSASSA_PKCS1_V1_5_SHA_1 », « EC_SIGN_P256_SHA256 », « rs256 », « AES_128 »…"""
    upper = name.upper()
    found: Found = []
    if upper.startswith(("SYMMETRIC", "GOOGLE_SYMMETRIC")):
        return [("AES", {"key_size": 256, "mode": "GCM", "usage": "encryption"})]
    if match := re.match(r"AES_?(128|192|256)", upper):
        return [("AES", {"key_size": int(match.group(1)), "usage": "encryption"})]
    if upper.startswith("HMAC"):
        digest = hash_name(upper.removeprefix("HMAC").strip("_").replace("SHA_", "SHA"))
        return [(f"HMAC-{digest}" if digest else "HMAC-SHA-256" if upper == "HMAC_256" else "HMAC", {"usage": "mac"})]
    if match := re.match(r"ML_DSA_(44|65|87)", upper):
        return [(f"ML-DSA-{match.group(1)}", {"usage": "signature"})]
    signing = usage == "signature" or "SIGN" in upper or "SSA" in upper or re.fullmatch(r"[RPE]S\d{3}", upper)
    role = "signature" if signing else "encryption" if "OAEP" in upper or "RSAES" in upper else usage
    if upper.startswith(("RSA", "RSASSA", "RSAES")) or re.fullmatch(r"[RP]S\d{3}", upper) or upper == "RSA1_5":
        size = re.search(r"(?<!SHA)(?<!SHA_)(1024|2048|3072|4096)", upper)
        found.append(("RSA", {"key_size": int(size.group(1)) if size else None, "usage": role}))
    elif upper.startswith(("EC", "ECDSA")) or re.fullmatch(r"ES\d{3}K?", upper):
        curve = next((value for key, value in _CURVES.items() if key in upper), (None, None))
        found.append(("ECDSA" if signing else "EC", {"curve": curve[0], "key_size": curve[1], "usage": role}))
    if match := re.search(r"SHA_?(1|224|256|384|512)(?!\d)", upper):
        digest = hash_name(f"sha{match.group(1)}")
        if digest and (match.group(1) == "1" or signing):
            found.append((digest, {"usage": "padding" if "OAEP" in upper else "signature"}))
    return found


def _pkcs11(called: str, node: ast.Call, names: dict[str, str]) -> Found:
    if not called.endswith(("generate_keypair", "generate_key")) or not node.args:
        return []
    kind = (dotted(node.args[0], names) or "").rsplit(".", 1)[-1]
    size = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else None
    if kind in {"RSA", "DSA", "DH"}:
        return [(kind, {"key_size": size if isinstance(size, int) else None})]
    others: dict[str, Found] = {
        "AES": [("AES", {"key_size": size if isinstance(size, int) else None, "usage": "encryption"})],
        "DES3": [("3DES", {"usage": "encryption"})], "EC": [("EC", {})]}
    return others.get(kind, [])


def find(content: str, path: str) -> list[Asset]:
    tree = parse(content)
    if tree is None:
        return []
    names = imports(tree)
    modules = set(names.values())

    def uses(*prefixes: str) -> bool:
        return any(m == p or m.startswith(p + ".") for m in modules for p in prefixes)

    aws, azure = uses("boto3", "botocore", "aiobotocore"), uses("azure.keyvault")
    google, hardware = uses("google.cloud.kms", "google.cloud.kms_v1"), uses("pkcs11", "PyKCS11")
    if not (aws or azure or google or hardware):
        return []
    lines = content.split("\n")
    assets: list[Asset] = []

    def emit(node: ast.expr, found: Found, symbol: str) -> None:
        context = " ".join(lines[node.lineno - 1].split())[:300]
        assets.extend(Asset(algorithm=algorithm, path=path, line=node.lineno, symbol=symbol, context=context, **details)
                      for algorithm, details in found)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if aws:
                for keyword in node.keywords:
                    value = keyword.value
                    if (keyword.arg in _AWS_KEYWORDS and isinstance(value, ast.Constant)
                            and isinstance(value.value, str)):
                        usage = "signature" if keyword.arg == "SigningAlgorithm" else "unknown"
                        emit(node, named(value.value, usage), f"AWS KMS {keyword.arg}")
            if azure and isinstance(node.func, ast.Attribute) and node.func.attr == "create_rsa_key":
                size = next((k.value.value for k in node.keywords
                             if k.arg == "size" and isinstance(k.value, ast.Constant)), None)
                emit(node, [("RSA", {"key_size": size if isinstance(size, int) else None})], "Azure Key Vault")
            if hardware:
                emit(node, _pkcs11(ast.unparse(node.func), node, names), "PKCS#11")
        elif isinstance(node, ast.Attribute) and isinstance(node.value, (ast.Name, ast.Attribute)):
            owner = ast.unparse(node.value).rsplit(".", 1)[-1]
            if azure and owner in {"SignatureAlgorithm", "EncryptionAlgorithm", "KeyWrapAlgorithm"}:
                emit(node, named(node.attr.upper()), f"Azure {owner}")
            elif google and owner == "CryptoKeyVersionAlgorithm":
                emit(node, named(node.attr), "Google Cloud KMS")
            elif hardware and owner == "Mechanism":
                parts = node.attr.split("_")
                digest = hash_name(parts[0])
                if digest:
                    emit(node, [(digest, {})], "PKCS#11")
                elif parts[0] in {"DES", "DES3"}:
                    emit(node, [("3DES" if parts[0] == "DES3" else "DES", {"usage": "encryption"})], "PKCS#11")
    return assets
