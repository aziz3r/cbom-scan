#!/usr/bin/env python3
"""Génère le rapport PDF : docs/rapport/cbom-scan-rapport.pdf.

Les tableaux des règles et des algorithmes sont lus dans la politique réellement
appliquée. La mise en page est faite par Google Chrome, sans autre dépendance.

    python scripts/rapport/generer.py
"""

import os
import subprocess
import sys
import tempfile
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cbomscan import __version__  # noqa: E402
from cbomscan.models import Severity  # noqa: E402
from cbomscan.policy import BLOCKING, catalog, ruleset  # noqa: E402

CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
OUTPUT = ROOT / "docs" / "rapport" / "cbom-scan-rapport.pdf"
CONTENT = Path(__file__).with_name("contenu.html")

STYLE = """
@page { size: A4; margin: 18mm 16mm 20mm;
  @bottom-center { content: counter(page); font: 9pt -apple-system, sans-serif; color: #6b7280; }
  @top-right { content: "cbom-scan — rapport de projet"; font: 8pt -apple-system, sans-serif; color: #9ca3af; } }
@page :first { margin: 0; @bottom-center { content: none; } @top-right { content: none; } }
body { font: 10.4pt/1.5 -apple-system, "Segoe UI", Inter, sans-serif; color: #15171c; margin: 0; }
h1 { font-size: 20pt; color: #0e7490; border-bottom: 2px solid #0e7490; padding-bottom: 4px;
     margin: 0 0 14px; break-before: page; }
h2 { font-size: 13.5pt; margin: 20px 0 8px; break-after: avoid; }
h3 { font-size: 11pt; margin: 14px 0 6px; color: #0e7490; break-after: avoid; }
p { margin: 0 0 8px; text-align: justify; }
ul, ol { margin: 0 0 10px; padding-left: 20px; } li { margin-bottom: 3px; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 14px; font-size: 9.2pt; }
th { background: #f0f7f9; text-align: left; } th, td { border: 1px solid #d8dce2; padding: 4px 7px; vertical-align: top; }
tr { break-inside: avoid; } thead { display: table-header-group; }
code { font: 9pt Menlo, Consolas, monospace; background: #f3f4f6; padding: 0 3px; border-radius: 3px; }
pre { font: 8.6pt/1.45 Menlo, Consolas, monospace; background: #0d1117; color: #e6edf3; padding: 10px 12px;
      border-radius: 6px; white-space: pre-wrap; break-inside: avoid; }
pre code { background: none; font-size: inherit; padding: 0; }
figure { margin: 10px 0 16px; break-inside: avoid; text-align: center; }
figure img { max-width: 100%; max-height: 160mm; border: 1px solid #e5e7eb; border-radius: 6px; }
figcaption { font-size: 8.8pt; color: #6b7280; margin-top: 5px; }
.note { border-left: 3px solid #0e7490; background: #f0f7f9; padding: 8px 12px; margin: 10px 0; break-inside: avoid; }
.garde { height: 297mm; box-sizing: border-box; padding: 45mm 22mm; background: #0d1117; color: #e6edf3; }
.garde h1 { font-size: 46pt; color: #fff; border: 0; margin: 0 0 6mm; break-before: auto; }
.garde .sous { font-size: 16pt; color: #39c5cf; margin-bottom: 18mm; }
.garde p { text-align: left; color: #b1bac4; font-size: 11.5pt; }
.garde .pied { margin-top: 55mm; font-size: 10.5pt; }
.sommaire h1 { break-before: auto; } .sommaire ol { font-size: 11.5pt; line-height: 2; padding-left: 34px; }
.sommaire a { color: #15171c; text-decoration: none; }
"""


def rules_table() -> str:
    rows = []
    for order, rule in enumerate(ruleset()["rules"], 1):
        severity = Severity(rule["severity"])
        rows.append(f"<tr><td>{order}</td><td><code>{rule['id']}</code></td><td>{severity.label}</td>"
                    f"<td>{'oui' if severity in BLOCKING else 'non'}</td><td>{escape(rule['title'])}</td>"
                    f"<td>{escape(rule.get('reference', ''))}</td></tr>")
    return ("<table><thead><tr><th>#</th><th>Règle</th><th>Gravité</th><th>Bloque</th><th>Intitulé</th>"
            f"<th>Référence</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


def algorithms_table() -> str:
    quantum = {"vulnerable": "vulnérable", "resistant": "résistant", "unknown": "inconnu",
               "not-applicable": "sans objet"}
    rows = [f"<tr><td>{escape(name)}</td><td>{escape(entry['primitive'])}</td>"
            f"<td>{quantum[entry['quantum']]}</td><td>{entry.get('nist_level', '')}</td></tr>"
            for name, entry in catalog().items()]
    return ("<table><thead><tr><th>Algorithme</th><th>Primitive</th><th>Face au quantique</th>"
            f"<th>Niveau NIST</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


def build() -> str:
    body = CONTENT.read_text(encoding="utf-8")
    for key, value in {"version": __version__, "regles": rules_table(), "algorithmes": algorithms_table(),
                       "nombre_regles": str(len(ruleset()["rules"])), "docs": (ROOT / "docs").as_uri()}.items():
        body = body.replace("{{" + key + "}}", value)
    if "{{" in body.replace("{{ ", ""):
        raise SystemExit("variable non remplacée dans contenu.html")
    return f'<!doctype html><html lang="fr"><meta charset="utf-8"><title>cbom-scan — rapport</title><style>{STYLE}</style>{body}'


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        page = Path(temporary) / "rapport.html"
        page.write_text(build(), encoding="utf-8")
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        "--allow-file-access-from-files", f"--print-to-pdf={OUTPUT}", page.as_uri()],
                       check=True, capture_output=True, timeout=180)
    print(f"Écrit : {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size // 1024} Ko)")


if __name__ == "__main__":
    main()
