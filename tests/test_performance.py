"""Entrées conçues pour ralentir l'analyse : la CI ne doit jamais être immobilisée.

Les bornes sont généreuses (dix fois le temps mesuré) pour ne pas être fragiles ;
elles détectent un retour à une complexité quadratique ou cubique, qui multiplie
ces durées par cent ou mille.
"""

import time

import pytest

from cbomscan.analyzers import python_analyzer
from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.scanner import scan

analyzer = PythonAnalyzer()


def timed(code: str) -> tuple[float, list, bool]:
    started = time.perf_counter()
    assets, has_error = analyzer.analyze(code.encode(), "x.py")
    return time.perf_counter() - started, assets, has_error


@pytest.mark.parametrize("name, code, limit", [
    ("appels imbriqués", "f(" * 600 + "1" + ")" * 600 + "\n", 3),
    ("md5 imbriqués", "import hashlib\n" + "hashlib.md5(" * 300 + "b'x'" + ")" * 300 + "\n", 6),
    ("chaîne d'attributs", "import hashlib\nx = hashlib" + ".a" * 5000 + "\n", 3),
    ("listes imbriquées", "[" * 900 + "]" * 900 + "\n", 3),
    ("8000 affectations dans une fonction",
     "import hashlib\ndef f():\n" + "    h = hashlib.md5()\n    h.update(x)\n" * 8000, 15),
    ("20000 lignes plates", "import hashlib\n" + "hashlib.md5(b'x')\n" * 20000, 15),
    ("2 Mo de commentaires", "#" * 1_900_000 + "\n", 3),
    ("clés RSA à tailles variables",
     "from Crypto.PublicKey import RSA\n" + "".join(f"k{i} = RSA.generate({512 + i})\nk{i}.size_in_bits()\n"
                                                       for i in range(3000)), 15),
])
def test_hostile_input_stays_fast(name, code, limit):
    duration, _, _ = timed(code)
    assert duration < limit, f"{name} : {duration:.1f} s"


def test_work_grows_linearly_with_the_number_of_assignments():
    """Garde-fou contre un retour au quadratique : doubler l'entrée ne la quadruple pas."""
    def cost(n):
        return timed("import hashlib\ndef f():\n" + "    h = hashlib.md5()\n    h.update(x)\n" * n)[0]

    cost(200)  # chauffe
    small, large = min(cost(2000) for _ in range(3)), min(cost(8000) for _ in range(3))
    assert large < small * 12, f"x4 d'entrée => x{large / small:.1f} de temps"


def test_absurd_depth_is_reported_not_analyzed():
    duration, assets, has_error = timed("import hashlib\n" + "hashlib.md5(" * 2000 + "b''" + ")" * 2000)
    assert duration < 3 and has_error and assets == []


def test_depth_error_is_visible_in_coverage(tmp_path):
    (tmp_path / "x.py").write_text("[" * 1500 + "]" * 1500)
    assert scan(tmp_path).coverage.parse_errors == ["x.py"]


def test_context_budget_degrades_visibly(monkeypatch, tmp_path):
    monkeypatch.setattr(python_analyzer, "CONTEXT_BUDGET", 50)
    (tmp_path / "big.py").write_text("import hashlib\ndef f(password):\n" + "    hashlib.md5(password)\n" * 40)
    result = scan(tmp_path)
    assert any("analyse de contexte limitée" in note for note in result.coverage.notes)
    assert all("context-limited" in f.asset.flags for f in result.findings)
    assert not result.gate.passed or result.findings  # le verdict reste prudent
