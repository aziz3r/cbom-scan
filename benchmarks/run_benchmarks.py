#!/usr/bin/env python3
"""Mesures sur des dépôts open source, aux commits figés.

Le code des dépôts est lu, jamais exécuté.

    python benchmarks/run_benchmarks.py --repos /chemin/de/travail [--clone]
"""

import argparse
import platform
import statistics
import subprocess
from collections import Counter
from pathlib import Path

from cbomscan import __version__
from cbomscan.reporters import cbom
from cbomscan.scanner import scan

REPOSITORIES = {
    "python-jose": ("mpdavis/python-jose", "018b310ddb8b50dcfd09a0c152117835a21dd656"),
    "pyjwt": ("jpadilla/pyjwt", "0d231bfe088fc9af9a102ad04533daa50cbb2ac5"),
    "paramiko": ("paramiko/paramiko", "0e9ccb91e0f9a68f2587233d523ad7fe46e730fe"),
    "pycryptodome": ("Legrandin/pycryptodome", "3c046b5e791153851ec54bf4e197b815ee145211"),
    "cryptography": ("pyca/cryptography", "36b661e480cf01bca924e329a7701cd7f4773c16"),
    "pyopenssl": ("pyca/pyopenssl", "edd41a01e7853958afe578df97198400fc13c80f"),
    "flask": ("pallets/flask", "49943b5a94413a530761350f04e896f76e8d620e"),
    "django": ("django/django", "6627fe5101667a292bc47f62f37edc49eb593207"),
}
RUNS = 3


def git(*arguments: str) -> str:
    return subprocess.run(["git", "-c", f"core.hooksPath={__import__('os').devnull}", *arguments],
                          check=True, capture_output=True, text=True).stdout.strip()


def prepare(directory: Path, name: str, slug: str, commit: str, clone: bool) -> Path:
    path = directory / name
    if not path.exists():
        if not clone:
            raise SystemExit(f"{path} absent : relancer avec --clone")
        git("init", "-q", str(path))
        git("-C", str(path), "fetch", "-q", "--depth", "1", f"https://github.com/{slug}.git", commit)
        git("-C", str(path), "checkout", "-q", "FETCH_HEAD")
    head = git("-C", str(path), "rev-parse", "HEAD")
    if head != commit:
        raise SystemExit(f"{name} : commit {head} au lieu de {commit}")
    return path


def in_tests(path: str) -> bool:
    parts = path.lower().split("/")
    return any("test" in part for part in parts)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--clone", action="store_true", help="autoriser le téléchargement")
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "RESULTS.md")
    arguments = parser.parse_args()

    rows, details = [], []
    for name, (slug, commit) in REPOSITORIES.items():
        path = prepare(arguments.repos, name, slug, commit, arguments.clone)
        results = [scan(path) for _ in range(RUNS)]
        result = results[-1]
        started_cbom = __import__("time").perf_counter()
        cbom.render(result)  # lève une exception si le schéma n'est pas respecté
        cbom_seconds = __import__("time").perf_counter() - started_cbom
        coverage, counts = result.coverage, result.counts()
        findings = result.active
        outside = sum(1 for f in findings if not in_tests(f.asset.path))
        rows.append(
            f"| [{slug}](https://github.com/{slug}/tree/{commit}) | `{commit[:7]}` "
            f"| {coverage.python_files} | {coverage.pki_files} "
            f"| {statistics.median(r.duration for r in results):.2f} s | {cbom_seconds:.2f} s "
            f"| {len(findings)} | {outside} | {counts['critical']} | {counts['high']} "
            f"| {counts['quantum']} | {counts['review']} |")
        top = ", ".join(f"{rule} ({n})" for rule, n in Counter(
            f.rule_id for f in findings if f.rule_id != "OK001").most_common(5))
        details.append(f"- **{name}** : {top}")

    report = "\n".join([
        "# Benchmarks", "",
        f"cbom-scan {__version__}, Python {platform.python_version()}, {platform.system()} {platform.machine()}.",
        f"Durée d'analyse : médiane de {RUNS} exécutions. La génération et la validation du CBOM sont mesurées à part.",
        "Aucune configuration. Tous les CBOM ont passé la validation du schéma CycloneDX 1.6.", "",
        "| Dépôt | Commit | .py | Certificats/clés | Analyse | CBOM | Alertes et actifs | Hors tests | Critiques | Élevées | PQC | À vérifier |",
        "|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|", *rows, "",
        "## Règles les plus fréquentes", "", *details, "",
        "## Lecture", "",
        "Un grand nombre d'alertes ne veut pas dire qu'un projet est vulnérable : python-jose, PyJWT, Paramiko,",
        "PyCryptodome, cryptography et pyOpenSSL sont des bibliothèques de cryptographie qui implémentent et testent",
        "volontairement des algorithmes anciens, avec des clés d'essai dans leurs dépôts. Flask et Django sont des",
        "projets applicatifs : leurs quelques alertes sont plus représentatives d'un usage courant.",
        "La colonne « Hors tests » écarte les chemins contenant « test ».", "",
        "Ces mesures décrivent la vitesse et le volume, **pas la qualité** : voir `REVIEW.md` pour la précision et le rappel.", "",
    ])
    arguments.output.write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
