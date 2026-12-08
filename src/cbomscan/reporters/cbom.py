"""Export CBOM CycloneDX 1.6, validé contre le schéma officiel."""

from __future__ import annotations

import datetime as dt
import hashlib
from pathlib import Path
from typing import Any

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.component_evidence import ComponentEvidence, Occurrence
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CertificateProperties,
    CryptoAssetType,
    CryptoMode,
    CryptoPrimitive,
    CryptoProperties,
    ProtocolProperties,
    ProtocolPropertiesCipherSuite,
    ProtocolPropertiesType,
    RelatedCryptoMaterialProperties,
    RelatedCryptoMaterialType,
)
from cyclonedx.output.json import JsonV1Dot6
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from .. import __version__
from ..models import Finding
from ..policy import info, ruleset
from ..scanner import ScanResult

_MODES = {"ECB": CryptoMode.ECB, "CBC": CryptoMode.CBC, "GCM": CryptoMode.GCM,
          "CCM": CryptoMode.CCM, "CFB": CryptoMode.CFB, "CFB8": CryptoMode.CFB,
          "OFB": CryptoMode.OFB, "CTR": CryptoMode.CTR}
_AEAD_MODES = {"GCM", "CCM", "GCM-SIV", "SIV", "OCB", "EAX"}


class CbomValidationError(RuntimeError):
    pass


def _ref(*parts: object) -> str:
    digest = hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:16]
    return f"crypto-{digest}"


def _algorithm_properties(finding: Finding) -> CryptoProperties:
    asset = finding.asset
    entry = info(asset.algorithm)
    primitive = entry["primitive"]
    if asset.algorithm == "AES" and asset.mode in _AEAD_MODES:
        primitive = "ae"
    if asset.algorithm == "RSA" and asset.usage == "signature":
        primitive = "signature"
    nist_level = entry.get("nist_level")
    if asset.algorithm == "AES":
        nist_level = {128: 1, 192: 3, 256: 5}.get(asset.key_size) if asset.key_size is not None else None
    classical = entry.get("classical")
    if asset.algorithm == "AES":
        classical = asset.key_size
    parameter = str(asset.key_size) if asset.key_size and not asset.curve else None
    mode = _MODES.get(asset.mode) if asset.mode else None
    if asset.mode and mode is None:
        mode = CryptoMode.OTHER
    return CryptoProperties(
        asset_type=CryptoAssetType.ALGORITHM,
        algorithm_properties=AlgorithmProperties(
            primitive=CryptoPrimitive(primitive),
            parameter_set_identifier=parameter,
            curve=asset.curve,
            mode=mode,
            classical_security_level=classical,  # omis si non établi
            nist_quantum_security_level=nist_level,
        ),
    )


def _evidence(findings: list[Finding]) -> ComponentEvidence:
    occurrences = []
    for index, finding in enumerate(findings):
        asset = finding.asset
        occurrences.append(Occurrence(
            bom_ref=_ref("occurrence", finding.fingerprint, asset.line, asset.symbol, index),
            location=asset.path,
            line=asset.line or None,
            symbol=asset.symbol or None,
            additional_context=f"{finding.rule_id} ; usage={asset.usage} ; confiance={asset.confidence}",
        ))
    return ComponentEvidence(occurrences=occurrences)


def _properties(findings: list[Finding]) -> list[Property]:
    worst = min(findings, key=lambda f: f.severity.rank)
    values = {
        "cbom-scan:risk": worst.severity.value,
        "cbom-scan:classical": worst.classical.value,
        "cbom-scan:quantum": worst.quantum.value,
    }
    if worst.priority:
        values["cbom-scan:migration-priority"] = worst.priority
    properties = [Property(name=k, value=v) for k, v in values.items()]
    properties += [Property(name="cbom-scan:rule-id", value=r)
                   for r in sorted({f.rule_id for f in findings})]
    return properties


def _grouping_key(finding: Finding) -> tuple[Any, ...]:
    asset = finding.asset
    if asset.kind in {"certificate", "key"}:
        return (asset.kind, asset.path, asset.line, asset.context)
    if asset.kind == "protocol" and asset.algorithm.startswith(("SSLv", "TLSv")):
        return ("protocol", asset.algorithm)
    return ("algorithm", asset.algorithm, asset.key_size, asset.mode, asset.curve,
            finding.quantum.value, asset.usage)


def build_bom(result: ScanResult) -> Bom:
    bom = Bom()
    bom.metadata.timestamp = result.timestamp
    bom.metadata.component = Component(
        name=Path(result.target).resolve().name or result.target,
        type=ComponentType.APPLICATION, bom_ref="scanned-project")
    bom.metadata.tools.components.add(Component(
        name="cbom-scan", version=__version__, type=ComponentType.APPLICATION, bom_ref="tool-cbom-scan"))
    summary = {
        "cbom-scan:score-hygiene": "non-evaluable" if result.scores.hygiene is None else str(result.scores.hygiene),
        "cbom-scan:score-pqc": "non-evaluable" if result.scores.pqc is None else str(result.scores.pqc),
        "cbom-scan:gate": "passed" if result.gate.passed else "failed",
        "cbom-scan:verdict": result.verdict,
        "cbom-scan:blind-spots": str(len(result.coverage.blind_spots)),
        "cbom-scan:ruleset-version": ruleset()["version"],
        "cbom-scan:python-files": str(result.coverage.python_files),
        "cbom-scan:pki-files": str(result.coverage.pki_files),
    }
    for name, value in summary.items():
        bom.metadata.properties.add(Property(name=name, value=value))

    groups: dict[tuple[Any, ...], list[Finding]] = {}
    for finding in result.active:
        groups.setdefault(_grouping_key(finding), []).append(finding)

    def algorithm_component(finding: Finding, ref: str, findings: list[Finding]) -> Component:
        return Component(
            name=finding.asset.display_name, type=ComponentType.CRYPTOGRAPHIC_ASSET, bom_ref=ref,
            crypto_properties=_algorithm_properties(finding),
            evidence=_evidence(findings), properties=_properties(findings))

    for key, findings in groups.items():
        first = findings[0]
        asset = first.asset
        ref = _ref(*key)
        name = asset.display_name
        if key[0] == "algorithm":
            bom.components.add(algorithm_component(first, ref, findings))
            continue
        if key[0] == "protocol":
            suites = [ProtocolPropertiesCipherSuite(name=s)
                      for s in asset.extra.get("accepted_suites", [])]
            crypto = CryptoProperties(
                asset_type=CryptoAssetType.PROTOCOL,
                protocol_properties=ProtocolProperties(
                    type=ProtocolPropertiesType.TLS,
                    version=asset.algorithm.removeprefix("TLSv").removeprefix("SSLv"),
                    cipher_suites=suites or None))
        elif asset.kind == "certificate":
            key_ref = _ref("certificate-key", *key)
            bom.components.add(Component(
                name=f"{name} (clé du certificat)", type=ComponentType.CRYPTOGRAPHIC_ASSET,
                bom_ref=key_ref, crypto_properties=_algorithm_properties(first)))
            crypto = CryptoProperties(
                asset_type=CryptoAssetType.CERTIFICATE,
                certificate_properties=CertificateProperties(
                    subject_name=asset.extra["subject"], issuer_name=asset.extra["issuer"],
                    not_valid_before=dt.datetime.fromisoformat(asset.extra["not_before"]),
                    not_valid_after=dt.datetime.fromisoformat(asset.extra["not_after"]),
                    subject_public_key_ref=BomRef(key_ref), certificate_format="X.509"))
            name = f"Certificat {asset.path}"
        else:
            private = "private-key" in asset.flags
            # La valeur de la clé n'est jamais renseignée.
            crypto = CryptoProperties(
                asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                related_crypto_material_properties=RelatedCryptoMaterialProperties(
                    type=RelatedCryptoMaterialType.PRIVATE_KEY if private
                    else RelatedCryptoMaterialType.PUBLIC_KEY,
                    size=asset.key_size, format=asset.extra.get("format")))
            name = f"{asset.symbol} {asset.display_name} ({asset.path})"
        bom.components.add(Component(
            name=name, type=ComponentType.CRYPTOGRAPHIC_ASSET, bom_ref=ref,
            crypto_properties=crypto, evidence=_evidence(findings), properties=_properties(findings)))

    seen: set[str] = set()
    for item in result.coverage.dependencies:
        if item.purl in seen:
            continue
        seen.add(item.purl)
        bom.components.add(Component(
            name=item.name, version=item.version, type=ComponentType.LIBRARY,
            bom_ref=_ref("library", item.purl), purl=PackageURL.from_string(item.purl),
            properties=[Property(name="cbom-scan:analysis", value=item.status),
                        Property(name="cbom-scan:declared-in", value=item.path)]))

    for component in bom.components:
        bom.register_dependency(component)
    bom.register_dependency(bom.metadata.component, list(bom.components))
    return bom


def render(result: ScanResult) -> str:
    """JSON CycloneDX validé. Lève CbomValidationError s'il n'est pas conforme."""
    output = JsonV1Dot6(build_bom(result)).output_as_string(indent=2)
    validate(output)
    return output + "\n"


def validate(content: str) -> None:
    errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(content)
    if errors:
        raise CbomValidationError(f"CBOM non conforme au schéma CycloneDX 1.6 : {errors}")
