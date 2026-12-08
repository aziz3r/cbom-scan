"""Rapport HTML autonome et interactif."""

from __future__ import annotations

import json
from importlib import resources
from typing import Any

from ..scanner import ScanResult
from . import cbom, markdown
from .common import result_dict


def scenario(label: str, result: ScanResult, command: str, cbom_text: str | None = None) -> dict[str, Any]:
    return {
        "label": label,
        "command": command,
        "report": result_dict(result),
        "markdown": markdown.render(result),
        "cbom": cbom_text if cbom_text is not None else cbom.render(result),
    }


def render(scenarios: list[dict[str, Any]], server: dict[str, Any] | None = None) -> str:
    """`server` active l'interface locale : choix d'un dossier et analyse."""
    data: dict[str, Any] = {"scenarios": scenarios}
    if server is not None:
        data["server"] = server
    payload = json.dumps(data, ensure_ascii=False)
    # Empêche une chaîne du dépôt analysé de fermer la balise <script>.
    payload = payload.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    template = (resources.files("cbomscan") / "data" / "report.html").read_text(encoding="utf-8")
    csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
    if server is not None:
        csp += "; connect-src 'self'"
    # __DATA__ en dernier : le contenu analysé ne doit jamais être réinterprété.
    return template.replace("__CSP__", csp).replace("__DATA__", payload)
