"""Éléments partagés par les rapports."""

from __future__ import annotations

import re
from typing import Any

from .. import __version__
from ..models import Finding
from ..scanner import ScanResult

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏ -‮⁦-⁩]")


def clean(value: str) -> str:
    """Retire les caractères de contrôle (séquences ANSI, inversions bidi)."""
    return _CONTROL_RE.sub("�", value)


def location(finding: Finding) -> str:
    asset = finding.asset
    return clean(f"{asset.path}:{asset.line}" if asset.line else asset.path)


def score_text(value: int | None) -> str:
    return "non évaluable" if value is None else f"{value}/100"


def status_text(result: ScanResult, finding: Finding) -> str:
    if finding.suppressed:
        return "exception"
    if not result.has_baseline:
        return ""
    return "nouveau" if finding.status == "new" else "existant"


def proof(finding: Finding) -> str:
    """Sur quoi repose ce résultat. Vide pour un fichier ou un serveur."""
    asset = finding.asset
    if "from-learned" in asset.flags:
        return "appris d'une exécution passée"
    if "generated" in asset.flags:
        return "obtenu avec des valeurs inventées"
    if "reached-by-generation" in asset.flags:
        return "lu, atteint avec des valeurs inventées"
    if asset.source == "runtime" or "confirmed-at-runtime" in asset.flags:
        return "observé à l'exécution"
    if asset.source != "code":
        return ""
    if "line-executed" in asset.flags:
        return "lu, ligne exécutée"
    if "not-executed" in asset.flags:
        return "lu, jamais exécuté"
    return "lu seulement"


def finding_dict(result: ScanResult, finding: Finding) -> dict[str, Any]:
    asset = finding.asset
    return {
        "rule": finding.rule_id,
        "severity": finding.severity.value,
        "severity_label": finding.severity.label,
        "title": finding.title,
        "algorithm": asset.display_name,
        "usage": asset.usage,
        "location": location(finding),
        "path": clean(asset.path),
        "line": asset.line,
        "symbol": clean(asset.symbol),
        "source": asset.source,
        "confirmed": "confirmed-at-runtime" in asset.flags,
        "proof": proof(finding),
        "confidence": asset.confidence,
        "classical": finding.classical.value,
        "quantum": finding.quantum.value,
        "priority": finding.priority,
        "recommendation": finding.recommendation,
        "reference": finding.reference,
        "blocking": finding.blocking,
        "status": status_text(result, finding),
        "suppression_reason": clean(finding.suppression_reason or "") or None,
        "fingerprint": finding.fingerprint,
    }


def result_dict(result: ScanResult) -> dict[str, Any]:
    coverage = result.coverage
    return {
        "tool": {"name": "cbom-scan", "version": __version__},
        "target": clean(result.target),
        "timestamp": result.timestamp.isoformat(),
        "duration_seconds": round(result.duration, 3),
        "scores": {"hygiene": result.scores.hygiene, "pqc_readiness": result.scores.pqc},
        "gate": {"passed": result.gate.passed, "reasons": result.gate.reasons,
                 "verdict": result.verdict, "gaps": result.gaps,
                 "strict_pqc": result.strict_pqc, "min_score": result.min_score,
                 "baseline": result.has_baseline},
        "counts": dict(result.counts()),
        "runtime": result.runtime,
        "coverage": {
            "files_seen": coverage.files_seen, "python_files": coverage.python_files,
            "pki_files": coverage.pki_files,
            "languages": coverage.languages,
            "dependencies": [{"name": clean(d.name), "ecosystem": d.ecosystem, "version": d.version,
                              "status": d.status, "path": clean(d.path)} for d in coverage.dependencies],
            "blind_spots": [{"path": clean(b.path), "line": b.line, "reason": clean(b.reason)}
                            for b in coverage.blind_spots],
            "parse_errors": [clean(p) for p in coverage.parse_errors],
            "skipped": [clean(p) for p in coverage.skipped],
            "unsupported_languages": coverage.unsupported,
            "network_errors": [clean(p) for p in coverage.network_errors],
            "runtime_problems": [clean(p) for p in coverage.runtime_problems],
            "notes": [clean(p) for p in coverage.notes],
        },
        "findings": [finding_dict(result, f) for f in result.findings],
    }


def files_summary(result: ScanResult) -> str:
    """« 4 fichier(s) Python, 2 fichier(s) Java, 1 certificat(s)/clé(s) »"""
    coverage = result.coverage
    parts = [f"{count} fichier(s) {name}" for name, count in sorted(coverage.languages.items())]
    parts.append(f"{coverage.pki_files} certificat(s)/clé(s)")
    return ", ".join(parts)


def coverage_warnings(result: ScanResult) -> list[str]:
    coverage = result.coverage
    warnings = []
    if coverage.parse_errors:
        warnings.append(f"{len(coverage.parse_errors)} fichier(s) avec erreur de syntaxe (analyse partielle) : "
                        + ", ".join(coverage.parse_errors[:5]))
    if coverage.skipped:
        warnings.append(f"{len(coverage.skipped)} élément(s) non analysé(s) : "
                        + ", ".join(coverage.skipped[:5]))
    if coverage.unsupported:
        listing = ", ".join(f"{name} ({count})" for name, count in sorted(coverage.unsupported.items()))
        searched = " (seule une recherche textuelle de noms y a été faite)" if coverage.text_search else ""
        warnings.append(f"Langages non analysés : {listing}{searched}")
    warnings += [f"Zone aveugle {b.path}:{b.line} : {b.reason}" for b in coverage.blind_spots]
    warnings += [f"Exécution : {problem}" for problem in coverage.runtime_problems]
    warnings += coverage.network_errors + coverage.notes
    return [clean(w) for w in warnings]
