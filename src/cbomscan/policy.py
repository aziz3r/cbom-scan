"""Moteur de politique : transforme des faits en jugements."""

from __future__ import annotations

from fnmatch import fnmatch
from functools import lru_cache
from importlib import resources
from typing import Any, cast

import yaml

from .config import Config
from .models import Asset, Classical, Finding, Quantum, Severity

BLOCKING = {Severity.CRITICAL, Severity.HIGH}
TENTATIVE = {"textual", "generated", "learned", "binary-signature"}
_CONDITIONS = {"algorithm", "usage", "mode", "kind", "flag", "not_flag",
               "key_size_below", "key_size_missing", "quantum"}


def _load(name: str) -> Any:
    return yaml.safe_load((resources.files("cbomscan") / "data" / name).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def catalog() -> dict[str, dict[str, Any]]:
    return cast("dict[str, dict[str, Any]]", _load("algorithms.yaml"))


@lru_cache(maxsize=1)
def ruleset() -> dict[str, Any]:
    data = cast("dict[str, Any]", _load("rules.yaml"))
    for rule in data["rules"]:
        unknown = set(rule["when"]) - _CONDITIONS
        if unknown:
            raise ValueError(f"règle {rule['id']} : conditions inconnues {unknown}")
    return data


def info(algorithm: str) -> dict[str, Any]:
    return catalog().get(algorithm, catalog()["unknown"])


def quantum_status(asset: Asset) -> Quantum:
    if "hybrid" in asset.flags:
        return Quantum.HYBRID
    if asset.algorithm == "X25519MLKEM768":
        return Quantum.HYBRID
    status = Quantum(info(asset.algorithm)["quantum"])
    if asset.algorithm == "unknown" and asset.mode:
        return Quantum.UNKNOWN
    return status


def _condition_holds(key: str, expected: Any, asset: Asset, quantum: Quantum) -> bool:
    """Vrai si la condition `key` de la règle est satisfaite par l'actif."""
    if key in {"algorithm", "usage", "mode", "kind"}:
        return bool(getattr(asset, key) in expected)
    if key == "flag":
        return bool(expected in asset.flags)
    if key == "not_flag":
        return bool(expected not in asset.flags)
    if key == "key_size_below":
        return asset.key_size is not None and asset.key_size < expected
    if key == "key_size_missing":
        return (asset.key_size is None) is bool(expected)
    if key == "quantum":
        return bool(quantum.value in expected)
    raise ValueError(f"condition inconnue : {key}")  # déjà refusée au chargement de la politique


def _matches(when: dict[str, Any], asset: Asset, quantum: Quantum) -> bool:
    return all(_condition_holds(key, expected, asset, quantum) for key, expected in when.items())


def migration_priority(asset: Asset, config: Config) -> str:
    """Priorité d'un actif vulnérable au quantique (urgente, haute, normale)."""
    lifetime = config.data_lifetime_years
    for pattern, years in config.lifetime_overrides:
        if fnmatch(asset.path, pattern):
            lifetime = years
            break
    confidentiality = asset.usage in {"key-establishment", "encryption"}
    if lifetime is None:
        return "haute" if confidentiality else "normale"
    exceeded = lifetime + config.migration_years > config.quantum_horizon_years
    if confidentiality:
        return "urgente" if exceeded else "normale"
    if asset.usage in {"signature", "cert-signature"}:
        return "normale"
    return "haute" if exceeded else "normale"


def evaluate(asset: Asset, config: Config, strict_pqc: bool = False) -> Finding:
    quantum = quantum_status(asset)
    for rule in ruleset()["rules"]:
        if rule["id"] in config.disabled_rules or not _matches(rule["when"], asset, quantum):
            continue
        break
    else:  # la règle par défaut a été désactivée
        rule = {"id": "OK001", "severity": "ok", "classical": "ok", "title": "Aucune règle active",
                "recommendation": "", "reference": ""}

    severity = Severity(rule["severity"])
    classical = Classical(rule["classical"])
    recommendation = rule["recommendation"]
    if isinstance(recommendation, dict):
        recommendation = recommendation.get(asset.usage, recommendation["default"])

    # Un actif non identifié ou non résolu n'est jamais déclaré conforme.
    unresolved = asset.algorithm == "unknown" or "unresolved" in asset.flags
    if unresolved and severity in {Severity.OK, Severity.INFO, Severity.QUANTUM}:
        classical = Classical.UNKNOWN
        if severity != Severity.QUANTUM:
            severity = Severity.REVIEW
    if severity == Severity.QUANTUM and asset.algorithm in {"RSA", "DSA", "DH"} and asset.key_size is None:
        classical = Classical.UNKNOWN

    # Un nom repéré dans du texte, ou obtenu avec des valeurs inventées, n'est pas un usage
    # établi : ni blocage, ni priorité.
    textual = bool(asset.flags & TENTATIVE)
    blocking = severity in BLOCKING
    if strict_pqc and quantum == Quantum.VULNERABLE and not textual:
        blocking = True
    priority = migration_priority(asset, config) if quantum == Quantum.VULNERABLE and not textual else None
    return Finding(
        asset=asset, rule_id=rule["id"], severity=severity, classical=classical,
        quantum=quantum, title=rule["title"], recommendation=recommendation,
        reference=rule.get("reference", ""), blocking=blocking, priority=priority,
    )
