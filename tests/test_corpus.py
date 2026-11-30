"""Non-régression sur le corpus annoté."""

import importlib.util

from conftest import ROOT

spec = importlib.util.spec_from_file_location("evaluate_corpus", ROOT / "benchmarks" / "evaluate_corpus.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_no_regression_on_corpus():
    rows, errors = module.evaluate()
    standard = [r for r in rows if "hard" not in r[0]]
    assert module.metrics(standard) == (1.0, 1.0), errors
    # Les limites connues restent documentées : si l'une est levée, mettre à jour le README.
    assert module.metrics(rows)[0] == 1.0, errors
