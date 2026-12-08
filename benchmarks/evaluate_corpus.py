#!/usr/bin/env python3
"""Précision et rappel sur le corpus annoté (`# expect: ALGORITHME`).

Une détection est correcte si fichier, ligne et algorithme concordent. Les
hachages imbriqués en paramètre sont fusionnés avec l'appel parent par l'outil.
"""

import re
import sys
from collections import Counter
from pathlib import Path

from cbomscan.analyzers.java_analyzer import JavaAnalyzer
from cbomscan.analyzers.javascript_analyzer import JavaScriptAnalyzer
from cbomscan.analyzers.python_analyzer import PythonAnalyzer

CORPUS = Path(__file__).parent / "corpus"
EXPECT = re.compile(r"(?:#|//)\s*expect:\s*(.+?)\s*$")


def evaluate():
    analyzers = {".py": PythonAnalyzer(), ".js": JavaScriptAnalyzer(), ".java": JavaAnalyzer()}
    rows, errors = [], []
    for path in sorted(p for p in CORPUS.iterdir() if p.suffix in analyzers):
        source = path.read_bytes()
        expected = Counter()
        for number, line in enumerate(source.decode().splitlines(), 1):
            match = EXPECT.search(line)
            if match:
                for name in match.group(1).split(","):
                    expected[(number, name.strip())] += 1
        assets = analyzers[path.suffix].inspect(source, path.name).assets
        detected = Counter((a.line, a.algorithm) for a in assets)
        true = sum((expected & detected).values())
        false_positive = detected - expected
        missed = expected - detected
        rows.append((path.name, sum(expected.values()), true, sum(false_positive.values()), sum(missed.values())))
        errors += [f"faux positif  {path.name}:{line} {name}" for line, name in sorted(false_positive.elements())]
        errors += [f"manqué        {path.name}:{line} {name}" for line, name in sorted(missed.elements())]
    return rows, errors


def metrics(rows):
    expected = sum(r[1] for r in rows)
    true = sum(r[2] for r in rows)
    false = sum(r[3] for r in rows)
    precision = true / (true + false) if true + false else 1.0
    recall = true / expected if expected else 1.0
    return precision, recall


if __name__ == "__main__":
    rows, errors = evaluate()
    print(f"{'fichier':<26}{'attendus':>9}{'trouvés':>9}{'faux +':>8}{'manqués':>9}")
    for row in rows:
        print(f"{row[0]:<26}{row[1]:>9}{row[2]:>9}{row[3]:>8}{row[4]:>9}")
    for title, subset in (("Corpus complet", rows),
                          ("Hors cas difficiles", [r for r in rows if "hard" not in r[0]])):
        precision, recall = metrics(subset)
        print(f"\n{title} : précision {precision:.1%}, rappel {recall:.1%}")
    if errors:
        print("\n" + "\n".join(errors))
    precision, recall = metrics([r for r in rows if "hard" not in r[0]])
    sys.exit(0 if precision == 1.0 and recall == 1.0 else 1)
