"""Export SARIF 2.1.0 pour l'annotation du code dans GitHub."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..models import Finding, Severity
from ..scanner import ScanResult
from .common import clean

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.0", Severity.HIGH: "7.5", Severity.MEDIUM: "5.0",
                      Severity.QUANTUM: "4.0", Severity.REVIEW: "2.0"}


def _level(finding: Finding) -> str:
    if finding.blocking:
        return "error"
    return "warning" if finding.severity in {Severity.MEDIUM, Severity.QUANTUM} else "note"


def render(result: ScanResult, prefix: str = "") -> str:
    """`prefix` : chemin du dossier analysé par rapport à la racine du dépôt."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in result.findings:
        if finding.severity in {Severity.OK, Severity.INFO} or finding.asset.source == "network":
            continue
        rules.setdefault(finding.rule_id, {
            "id": finding.rule_id,
            "name": finding.rule_id,
            "shortDescription": {"text": finding.title},
            "help": {"text": f"{finding.recommendation}\nRéférence : {finding.reference}"},
            "properties": {"tags": ["security", "cryptography"],
                           "security-severity": _SECURITY_SEVERITY.get(finding.severity, "4.0")},
        })
        path = f"{prefix.rstrip('/')}/{finding.asset.path}" if prefix else finding.asset.path
        entry = {
            "ruleId": finding.rule_id,
            "level": _level(finding),
            "message": {"text": f"{clean(finding.asset.display_name)} : {finding.title}. "
                                f"{finding.recommendation}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(path)},
                "region": {"startLine": max(finding.asset.line, 1)},
            }}],
            "partialFingerprints": {"cbomScan/v1": finding.fingerprint},
        }
        if result.has_baseline:
            entry["baselineState"] = "unchanged" if finding.status == "existing" else "new"
        if finding.suppressed:
            entry["suppressions"] = [{"kind": "inSource",
                                      "justification": clean(finding.suppression_reason or "")}]
        results.append(entry)
    document = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cbom-scan", "version": __version__,
                                "rules": [rules[k] for k in sorted(rules)]}},
            "results": results,
        }],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
