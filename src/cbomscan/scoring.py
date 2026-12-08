"""Deux scores publiés et reproductibles. Voir docs/scoring.md."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .models import Finding, Quantum, Severity

WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 15, Severity.MEDIUM: 7, Severity.REVIEW: 2}
REPEAT_FACTOR = 0.2  # une répétition de la même règle compte pour 20 %
RULE_CAP = 2  # une règle ne retire jamais plus de 2 fois son poids
CEILINGS = {Severity.CRITICAL: 49, Severity.HIGH: 79}

PQC_WEIGHTS = {"key-establishment": 3, "encryption": 3, "unknown": 2,
               "signature": 2, "cert-signature": 1}


@dataclass
class Scores:
    hygiene: int | None  # None : non évaluable
    pqc: int | None


def hygiene_score(findings: list[Finding]) -> int | None:
    """Pénalités uniquement : aucun bon actif ne compense un mauvais."""
    active = [f for f in findings if not f.suppressed]
    if not active:
        return None
    seen: Counter[str] = Counter()
    per_rule: dict[str, float] = {}
    caps: dict[str, float] = {}
    for finding in sorted(active, key=lambda f: f.severity.rank):
        weight = WEIGHTS.get(finding.severity)
        if weight is None:
            continue
        factor = 1.0 if seen[finding.rule_id] == 0 else REPEAT_FACTOR
        seen[finding.rule_id] += 1
        per_rule[finding.rule_id] = per_rule.get(finding.rule_id, 0) + weight * factor
        caps[finding.rule_id] = max(caps.get(finding.rule_id, 0), weight * RULE_CAP)
    score = 100 - sum(min(total, caps[rule]) for rule, total in per_rule.items())
    for severity, ceiling in CEILINGS.items():
        if any(f.severity == severity for f in active):
            score = min(score, ceiling)
    return max(0, round(score))


def pqc_score(findings: list[Finding]) -> int | None:
    """Part pondérée des usages à clé publique déjà post-quantiques ou hybrides.

    Le chiffrement symétrique et le hachage sont exclus : ils ne doivent pas
    masquer une dépendance à RSA ou aux courbes elliptiques.
    """
    from .policy import info

    total = ready = 0
    for finding in findings:
        if finding.suppressed:
            continue
        public_key = info(finding.asset.algorithm).get("public_key", False)
        if not public_key:
            continue
        weight = PQC_WEIGHTS.get(finding.asset.usage, 2)
        total += weight
        if finding.quantum in {Quantum.RESISTANT, Quantum.HYBRID}:
            ready += weight
    return None if total == 0 else int(100 * ready / total)


def compute(findings: list[Finding]) -> Scores:
    # Recherche textuelle et valeurs inventées ne prouvent aucun usage : hors des scores.
    findings = [f for f in findings if not f.asset.flags & {"textual", "generated", "learned", "binary-signature"}]
    return Scores(hygiene=hygiene_score(findings), pqc=pqc_score(findings))
