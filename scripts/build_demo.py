#!/usr/bin/env python3
"""Génère demo/index.html à partir de vraies analyses des trois exemples."""

from pathlib import Path

from cbomscan.reporters import html
from cbomscan.scanner import scan

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    scenarios = []
    for label, name in (("Dépôt vulnérable", "vulnerable"), ("Transition", "transition"),
                        ("Post-quantique", "pqc")):
        relative = Path("examples") / name
        result = scan(ROOT / relative)
        result.target = relative.as_posix()  # pas de chemin personnel dans la page
        scenarios.append(html.scenario(label, result, f"cbom-scan {relative.as_posix()}"))
    output = ROOT / "demo" / "index.html"
    output.parent.mkdir(exist_ok=True)
    output.write_text(html.render(scenarios), encoding="utf-8")
    print(f"Écrit : {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
