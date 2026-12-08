"""Modèle de données partagé.

Les analyseurs produisent des *faits* (``Asset``). Le moteur de politique les
*juge* et produit des ``Finding``. Un analyseur ne décide jamais d'une gravité.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    QUANTUM = "quantum"
    REVIEW = "review"
    INFO = "info"
    OK = "ok"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)

    @property
    def label(self) -> str:
        return {
            "critical": "CRITIQUE",
            "high": "ÉLEVÉE",
            "medium": "MOYENNE",
            "quantum": "ATTENTION PQC",
            "review": "À VÉRIFIER",
            "info": "INFO",
            "ok": "CONFORME",
        }[self.value]


class Classical(StrEnum):
    """Axe 1 : robustesse face aux attaques actuelles."""

    OK = "ok"
    WEAK = "weak"
    BROKEN = "broken"
    UNKNOWN = "unknown"


class Quantum(StrEnum):
    """Axe 2 : exposition à un ordinateur quantique."""

    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    HYBRID = "hybrid"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not-applicable"


@dataclass
class Asset:
    """Un fait observé : tel algorithme, avec tels paramètres, à tel endroit."""

    algorithm: str
    path: str
    line: int
    kind: str = "algorithm"  # algorithm | certificate | key | protocol | config
    key_size: int | None = None
    mode: str | None = None
    curve: str | None = None
    # password-hash, signature, key-establishment, encryption, mac, kdf, hash,
    # non-security, cert-signature, padding, random, unknown
    usage: str = "unknown"
    symbol: str = ""
    confidence: str = "high"  # high | medium | low
    source: str = "code"  # code | file | network
    flags: set[str] = field(default_factory=set)
    extra: dict[str, Any] = field(default_factory=dict)
    context: str = ""  # ligne source normalisée : sert uniquement à l'empreinte

    @property
    def display_name(self) -> str:
        name = self.algorithm
        if self.algorithm in {"RSA", "DSA", "DH"} and self.key_size:
            name += f"-{self.key_size}"
        elif self.algorithm == "AES":
            if self.key_size:
                name += f"-{self.key_size}"
            if self.mode:
                name += f"-{self.mode}"
        elif self.curve:
            name += f" {self.curve}"
        elif self.mode:
            name += f"-{self.mode}"
        return name


@dataclass
class Finding:
    asset: Asset
    rule_id: str
    severity: Severity
    classical: Classical
    quantum: Quantum
    title: str
    recommendation: str
    reference: str = ""
    blocking: bool = False
    priority: str | None = None  # priorité de migration PQC
    fingerprint: str = ""
    status: str = "new"  # new | existing
    suppressed: bool = False
    suppression_reason: str | None = None


@dataclass(frozen=True)
class BlindSpot:
    """Un endroit où l'analyse sait qu'elle n'a pas pu voir."""

    path: str
    line: int
    reason: str


@dataclass
class Analysis:
    """Résultat d'un analyseur de code source."""

    assets: list[Asset]
    has_error: bool = False
    blind_spots: list[BlindSpot] = field(default_factory=list)


@dataclass
class Coverage:
    """Ce qui a été réellement analysé. Un score sans couverture est trompeur."""

    files_seen: int = 0
    python_files: int = 0
    pki_files: int = 0
    parse_errors: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    unsupported: dict[str, int] = field(default_factory=dict)
    runtime_problems: list[str] = field(default_factory=list)  # exécution incomplète
    text_search: bool = True  # recherche textuelle de noms dans les langages non analysés
    network_errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    blind_spots: list[BlindSpot] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    dependencies: list[Any] = field(default_factory=list)  # dependencies.Dependency
