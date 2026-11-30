#!/usr/bin/env python3
"""Génère docs/rules.md à partir de la politique réellement appliquée."""

from pathlib import Path

from cbomscan.models import Severity
from cbomscan.policy import BLOCKING, ruleset

ROOT = Path(__file__).resolve().parent.parent


def render() -> str:
    data = ruleset()
    lines = ["# Règles", "",
             f"Version de la politique : {data['version']}. Fichier généré par `scripts/build_rules_doc.py` : "
             "ne pas le modifier à la main.", "",
             "La première règle qui correspond l'emporte. Avec `--strict-pqc`, tout usage vulnérable au "
             "quantique bloque également.", "",
             "Les références indiquent l'origine d'une règle. Les gravités et les seuils sont des choix de "
             "ce projet, **pas** une certification de conformité.", "",
             "| Ordre | Règle | Gravité | Bloque | Intitulé | Référence |", "|--:|---|---|---|---|---|"]
    for order, rule in enumerate(data["rules"], 1):
        severity = Severity(rule["severity"])
        lines.append(f"| {order} | {rule['id']} | {severity.label} | "
                     f"{'oui' if severity in BLOCKING else 'non'} | {rule['title']} | {rule.get('reference', '')} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    (ROOT / "docs" / "rules.md").write_text(render(), encoding="utf-8")
