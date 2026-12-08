#!/usr/bin/env python3
"""Génère le rapport PDF : docs/rapport/cbom-scan-rapport.pdf.

Les tableaux (règles, algorithmes, tests, modules) et les extraits de sorties sont
produits à partir du code et d'analyses réelles. Les figures sont numérotées, et le
sommaire reçoit les numéros de page après une première mise en page.

    python docs/schemas/generer.py && python docs/schemas/rapport.py
    python scripts/rapport/generer.py

Google Chrome fait la mise en page ; `pdftotext` (poppler) sert à numéroter.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from html import escape, unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cbomscan import __version__  # noqa: E402
from cbomscan.models import Severity  # noqa: E402
from cbomscan.policy import BLOCKING, catalog, ruleset  # noqa: E402
from cbomscan.reporters import cbom, sarif  # noqa: E402
from cbomscan.reporters.common import result_dict  # noqa: E402
from cbomscan.runtime import prepare  # noqa: E402
from cbomscan.scanner import scan  # noqa: E402

CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
OUTPUT = ROOT / "docs" / "rapport" / "cbom-scan-rapport.pdf"
CONTENT = Path(__file__).with_name("contenu.html")

STYLE = """
@page { size: A4; margin: 18mm 16mm 19mm;
  @bottom-center { content: counter(page); font: 9pt -apple-system, sans-serif; color: #6b7280; }
  @bottom-left { content: "cbom-scan VERSION"; font: 8pt -apple-system, sans-serif; color: #9ca3af; }
  @top-right { content: "Rapport de projet"; font: 8pt -apple-system, sans-serif; color: #9ca3af; } }
@page :first { margin: 0; @bottom-center { content: none; } @bottom-left { content: none; } @top-right { content: none; } }
body { font: 10.3pt/1.52 -apple-system, "Segoe UI", Inter, sans-serif; color: #15171c; margin: 0; }
h1 { font-size: 21pt; color: #0e7490; border-bottom: 2.5px solid #0e7490; padding-bottom: 5px;
     margin: 0 0 16px; break-before: page; }
h2 { font-size: 13.5pt; margin: 20px 0 8px; break-after: avoid; border-left: 4px solid #0e7490; padding-left: 9px; }
h3 { font-size: 11pt; margin: 14px 0 6px; color: #0e7490; break-after: avoid; }
p { margin: 0 0 8px; text-align: justify; hyphens: auto; }
ul, ol { margin: 0 0 10px; padding-left: 20px; } li { margin-bottom: 3px; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 14px; font-size: 9.1pt; }
th { background: #eef6f8; text-align: left; } th, td { border: 1px solid #d8dce2; padding: 4px 7px; vertical-align: top; }
tbody tr:nth-child(even) td { background: #fafbfc; }
tr { break-inside: avoid; } thead { display: table-header-group; }
code { font: 8.9pt Menlo, Consolas, monospace; background: #f3f4f6; padding: 0 3px; border-radius: 3px; }
pre { font: 8.2pt/1.45 Menlo, Consolas, monospace; background: #0d1117; color: #e6edf3; padding: 10px 12px;
      border-radius: 6px; white-space: pre-wrap; word-break: break-word; break-inside: avoid; margin: 6px 0 14px; }
pre code { background: none; font-size: inherit; padding: 0; }
figure { margin: 10px 0 16px; break-inside: avoid; text-align: center; }
figure img { max-width: 100%; max-height: 205mm; border: 1px solid #e5e7eb; border-radius: 6px; }
figure.moyenne img { max-height: 120mm; } figure.petite img { max-height: 90mm; }
figcaption { font-size: 8.8pt; color: #4b5563; margin-top: 5px; font-style: italic; }
.note, .attention { border-left: 3.5px solid #0e7490; background: #eef6f8; padding: 8px 12px; margin: 10px 0;
      break-inside: avoid; border-radius: 0 5px 5px 0; }
.attention { border-color: #a16207; background: #fdf8ec; }
.chiffres { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 14px 0; }
.chiffres div { border: 1px solid #d8dce2; border-top: 3px solid #0e7490; border-radius: 5px; padding: 9px 8px;
      text-align: center; font-size: 8.8pt; color: #4b5563; }
.chiffres b { display: block; font-size: 19pt; color: #15171c; }
.garde { height: 297mm; box-sizing: border-box; padding: 34mm 22mm 20mm; background: #0d1117; color: #e6edf3; }
.garde h1 { font-size: 48pt; color: #fff; border: 0; margin: 0 0 4mm; padding: 0; break-before: auto; }
.garde .sous { font-size: 17pt; color: #39c5cf; margin-bottom: 9mm; }
.garde p { text-align: left; color: #b1bac4; font-size: 11.5pt; }
.garde img { width: 100%; border: 1px solid #30363d; border-radius: 8px; margin: 8mm 0 10mm; }
.garde .pied { border-top: 1px solid #30363d; padding-top: 5mm; font-size: 10.5pt; }
.tdm { break-before: page; } .tdm h1 { break-before: auto; }
.tdm .ligne { display: flex; gap: 6px; align-items: baseline; font-size: 10.6pt; line-height: 1.72; }
.tdm .ligne .points { flex: 1; border-bottom: 1px dotted #b6bcc6; }
.tdm a { color: #15171c; text-decoration: none; }
.tdm.figures .ligne { font-size: 9.2pt; line-height: 1.55; }
"""


def table(headers: list[str], rows: list[list[str]]) -> str:
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def rules_table() -> str:
    rows = [[str(order), f"<code>{r['id']}</code>", Severity(r["severity"]).label,
             "oui" if Severity(r["severity"]) in BLOCKING else "non", escape(r["title"]),
             escape(r.get("reference", ""))] for order, r in enumerate(ruleset()["rules"], 1)]
    return table(["#", "Règle", "Gravité", "Bloque", "Intitulé", "Référence"], rows)


def algorithms_table() -> str:
    quantum = {"vulnerable": "vulnérable", "resistant": "résistant", "unknown": "inconnu",
               "not-applicable": "sans objet"}
    rows = [[escape(name), escape(entry["primitive"]), quantum[entry["quantum"]], str(entry.get("nist_level", ""))]
            for name, entry in catalog().items()]
    return table(["Algorithme", "Primitive", "Face au quantique", "Niveau NIST"], rows)


def tests_table() -> tuple[str, int]:
    done = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                          cwd=ROOT, capture_output=True, text=True, check=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    counts = Counter(line.split("::")[0] for line in done.stdout.splitlines() if "::" in line)
    rows = []
    for path, number in counts.most_common():
        source = (ROOT / path).read_text(encoding="utf-8")
        title = re.match(r'\s*"""(.*?)(?:\n|""")', source, re.S)
        rows.append([f"<code>{Path(path).name}</code>", str(number), escape(title.group(1)) if title else ""])
    return table(["Fichier", "Tests", "Ce qu'il vérifie"], rows), sum(counts.values())


def modules_table() -> tuple[str, int]:
    rows, total = [], 0
    for path in sorted((ROOT / "src" / "cbomscan").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        lines = source.count("\n")
        total += lines
        title = re.match(r'(?:#.*\n)*\s*"""(.*?)(?:\n|""")', source, re.S)
        if title:
            rows.append([f"<code>{path.relative_to(ROOT / 'src' / 'cbomscan')}</code>", str(lines),
                         escape(title.group(1))])
    return table(["Module", "Lignes", "Rôle"], rows), total


def code(value: str) -> str:
    return f"<pre><code>{escape(value)}</code></pre>"


def excerpts() -> dict[str, str]:
    """Extraits réels, tirés de l'analyse de l'exemple « vulnerable »."""
    result = scan(ROOT / "examples" / "vulnerable")
    result.target = "vulnerable"
    document = json.loads(cbom.render(result))
    component = next(c for c in document["components"] if c["name"].startswith("RSA"))
    report = json.loads(sarif.render(result))
    finding = result_dict(result)["findings"][0]
    keep = ("rule", "severity", "title", "algorithm", "usage", "location", "proof", "confidence", "classical",
            "quantum", "priority", "blocking", "recommendation", "reference")
    return {
        "cbom_exemple": code(json.dumps(component, indent=2, ensure_ascii=False)),
        "sarif_exemple": code(json.dumps(report["runs"][0]["results"][0], indent=2, ensure_ascii=False)),
        "json_exemple": code(json.dumps({k: finding[k] for k in keep}, indent=2, ensure_ascii=False)),
    }


def rule_source() -> str:
    text = (ROOT / "src" / "cbomscan" / "data" / "rules.yaml").read_text(encoding="utf-8")
    start = text.index("  - id: CR018")
    return code(text[start:text.index("  - id: CR019", start)].rstrip())


def values() -> dict[str, str]:
    tests, total_tests = tests_table()
    modules, total_lines = modules_table()
    return {
        "version": __version__, "regles": rules_table(), "algorithmes": algorithms_table(),
        "nombre_regles": str(len(ruleset()["rules"])), "nombre_algorithmes": str(len(catalog())),
        "tests": tests, "total_tests": str(total_tests), "modules": modules,
        "lignes": f"{total_lines:,}".replace(",", " "), "regle_exemple": rule_source(),
        "dockerfile_exemple": code(prepare.dockerfile(ROOT / "examples" / "execution").rstrip()),
        "docs": (ROOT / "docs").as_uri(), **excerpts(),
    }


def number_figures(body: str) -> tuple[str, list[str]]:
    captions: list[str] = []

    def label(match: re.Match[str]) -> str:
        captions.append(f"Figure {len(captions) + 1}. {match.group(1)}")
        return f"<figcaption>{captions[-1]}</figcaption>"

    return re.sub(r"<figcaption>(.*?)</figcaption>", label, body, flags=re.S), captions


def contents(titles: list[str], pages: dict[str, int]) -> str:
    return "".join(f'<div class="ligne"><span>{t}</span><span class="points"></span>'
                   f'<span>{pages.get(plain(t), "")}</span></div>' for t in titles)


def plain(markup: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", "", markup)).split())


def build(replacements: dict[str, str], pages: dict[str, int]) -> tuple[str, list[str], list[str]]:
    body = CONTENT.read_text(encoding="utf-8")
    for key, value in replacements.items():
        body = body.replace("{{" + key + "}}", value)
    body, captions = number_figures(body)
    chapters = re.findall(r'<h1 id="[^"]+">(.*?)</h1>', body)
    body = body.replace("{{sommaire}}", contents(chapters, pages)).replace("{{figures}}", contents(captions, pages))
    if re.search(r"\{\{\w+\}\}", body):
        raise SystemExit("variable non remplacée dans contenu.html")
    style = STYLE.replace("VERSION", __version__)
    head = f'<!doctype html><html lang="fr"><meta charset="utf-8"><title>cbom-scan : rapport</title><style>{style}</style>'
    return head + body, chapters, captions


def render(html: str, folder: Path) -> None:
    page = folder / "rapport.html"
    page.write_text(html, encoding="utf-8")
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    "--allow-file-access-from-files", "--generate-pdf-document-outline",
                    f"--print-to-pdf={OUTPUT}", page.as_uri()], check=True, capture_output=True, timeout=300)


def locate(titles: list[str]) -> dict[str, int]:
    """Page de chaque titre, en ignorant la couverture et les tables."""
    if shutil.which("pdftotext") is None:
        return {}
    done = subprocess.run(["pdftotext", str(OUTPUT), "-"], capture_output=True, text=True, check=True)
    pages = [" ".join(p.split()) for p in done.stdout.split("\f")]
    front = {i for i, text in enumerate(pages) if i == 0 or "Sommaire" in text[:60] or "Table des figures" in text[:60]}
    found: dict[str, int] = {}
    for title in map(plain, titles):
        needle = title[:38]
        for number, text in enumerate(pages):
            if number not in front and needle in text:
                found[title] = number + 1
                break
    return found


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    replacements = values()
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        html, chapters, captions = build(replacements, {})
        render(html, folder)
        pages = locate(chapters + captions)
        render(build(replacements, pages)[0], folder)
    missing = [plain(t) for t in chapters + captions if plain(t) not in pages]
    if shutil.which("pdftotext") and missing:
        print("titres sans numéro de page :", missing)
    print(f"Écrit : {OUTPUT.relative_to(ROOT)} ({OUTPUT.stat().st_size // 1024} Ko, {len(captions)} figures)")


if __name__ == "__main__":
    main()
