"""Empreintes, baseline et exceptions en ligne."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from .models import Finding

FORMAT = 1

# cbom-scan: ignore[CR001] reason="identifiant de cache" until=2027-06-30
_SUPPRESS_RE = re.compile(
    r"(?:#|//|/\*)\s*cbom-scan:\s*ignore\[(?P<rules>[A-Z]{2}\d{3}(?:\s*,\s*[A-Z]{2}\d{3})*)\]"
    r"(?:\s+reason=\"(?P<reason>[^\"]*)\")?"
    r"(?:\s+until=(?P<until>\d{4}-\d{2}-\d{2}))?"
)


class BaselineError(ValueError):
    pass


def fingerprint(finding: Finding) -> str:
    """Indépendante du numéro de ligne : déplacer du code ne crée pas d'alerte.

    L'algorithme et ses paramètres en font partie : affaiblir une clé en crée une.
    """
    asset = finding.asset
    parts = [finding.rule_id, asset.path, asset.algorithm, str(asset.key_size),
             str(asset.mode), str(asset.curve), asset.usage, asset.symbol, asset.context]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:32]


def build(findings: list[Finding]) -> dict[str, Any]:
    counts = Counter(f.fingerprint for f in findings if not f.suppressed)
    return {"tool": "cbom-scan", "format": FORMAT, "fingerprints": dict(sorted(counts.items()))}


def save(findings: list[Finding], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build(findings), indent=2) + "\n", encoding="utf-8")


def load(path: Path) -> Counter[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("tool") != "cbom-scan" or data.get("format") != FORMAT:
            raise BaselineError(f"format de baseline non reconnu : {path}")
        return Counter({str(k): int(v) for k, v in data["fingerprints"].items()})
    except BaselineError:
        raise
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        raise BaselineError(f"baseline illisible ({path}) : {error}") from error


def apply(findings: list[Finding], baseline: Counter[str]) -> None:
    """Marque « existing » au plus autant d'occurrences qu'en contient la baseline."""
    remaining = Counter(baseline)
    for finding in findings:
        if not finding.suppressed and remaining[finding.fingerprint] > 0:
            remaining[finding.fingerprint] -= 1
            finding.status = "existing"


def apply_suppressions(findings: list[Finding], lines: list[str], today: dt.date) -> list[str]:
    """Applique les commentaires d'exception d'un fichier. Retourne les rejets."""
    problems = []
    for finding in findings:
        index = finding.asset.line - 1
        candidates = []
        if 0 <= index < len(lines):
            candidates.append(lines[index])
        if 0 < index <= len(lines) and lines[index - 1].lstrip().startswith(("#", "//", "/*")):
            candidates.append(lines[index - 1])
        for candidate in candidates:
            match = _SUPPRESS_RE.search(candidate)
            if not match or finding.rule_id not in re.split(r"\s*,\s*", match.group("rules")):
                continue
            where = f"{finding.asset.path}:{finding.asset.line}"
            reason = (match.group("reason") or "").strip()
            if not reason:
                problems.append(f"{where} : exception {finding.rule_id} refusée (reason obligatoire)")
                continue
            if match.group("until"):
                try:
                    until = dt.date.fromisoformat(match.group("until"))
                except ValueError:
                    problems.append(f"{where} : exception {finding.rule_id} refusée (date invalide)")
                    continue
                if until < today:
                    problems.append(f"{where} : exception {finding.rule_id} expirée le {until}")
                    continue
            finding.suppressed = True
            finding.suppression_reason = reason
            break
    return problems
