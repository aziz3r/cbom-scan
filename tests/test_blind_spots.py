"""Ce que l'analyse ne voit pas doit être dit, et les objets suivis quand c'est possible."""

import json

import pytest
from typer.testing import CliRunner

from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.cli import app
from cbomscan.reporters import cbom, html, markdown
from cbomscan.reporters.common import result_dict
from cbomscan.scanner import scan
from conftest import EXAMPLES

runner = CliRunner()


def found(code):
    return [(a.line, a.algorithm) for a in PythonAnalyzer().inspect(code.encode(), "x.py").assets]


def blind(code):
    return [b.reason for b in PythonAnalyzer().inspect(code.encode(), "x.py").blind_spots]


# ── Appels détournés désormais résolus ───────────────────────────────────────
@pytest.mark.parametrize("code, expected", [
    ("import hashlib\ngetattr(hashlib, 'md5')(b'')\n", [(2, "MD5")]),
    ("import importlib\nimportlib.import_module('hashlib').sha1(b'')\n", [(2, "SHA-1")]),
    ("__import__('hashlib').md5(b'')\n", [(1, "MD5")]),
    ("import hashlib\nT = {'a': hashlib.md5}\nT['a'](b'')\n", [(3, "MD5")]),
    ("import hashlib\nclass H:\n    def __init__(self):\n        self.f = hashlib.sha1\n    def run(self, d):\n"
     "        return self.f(d)\n", [(6, "SHA-1")]),
    ("import hashlib\ndef apply(f, d):\n    return f(d)\napply(hashlib.md5, b'')\n", [(4, "MD5")]),
    ("exec(\"import hashlib; hashlib.md5(b'')\")\n", [(1, "MD5")]),
    ("import jwt\nj = jwt.PyJWT()\nj.encode(p, k, algorithm='ES256')\n", [(3, "ECDSA")]),
    ("import pytest\nfrom jwt.api_jwt import PyJWT\n@pytest.fixture\ndef jwt() -> PyJWT:\n    return PyJWT()\n"
     "def test_x(jwt):\n    jwt.decode(t, k, algorithms=['HS256'])\n", [(7, "HMAC-SHA-256")]),
    ("import requests\ns = requests.Session()\ns.get(u, verify=False)\n", [(3, "TLS-unverified")]),
    ("from requests import Session\ndef f(s: Session):\n    s.post(u, verify=False)\n", [(3, "TLS-unverified")]),
])
def test_indirect_calls_are_resolved(code, expected):
    assert found(code) == expected


@pytest.mark.parametrize("code", [
    "def getattr(a, b):\n    return a\nimport hashlib\ngetattr(hashlib, 'md5')(b'')\n",
    "class H:\n    def run(self, d):\n        return self.f(d)\n",
    "import hashlib\nclass H:\n    def a(self):\n        self.f = hashlib.sha1\n    def b(self):\n"
    "        self.f = print\n    def c(self):\n        self.f(1)\n",
    "def exec(code):\n    pass\nexec(\"import hashlib; hashlib.md5()\")\n",
    "def f(jwt):\n    jwt.decode(t, k)\n",
])
def test_ambiguity_is_never_guessed(code):
    assert found(code) == []


@pytest.mark.parametrize("code, reason", [
    ("exec(source)\n", "exec/eval"),
    ("eval(input())\n", "exec/eval"),
    ("import hashlib\ngetattr(hashlib, name)(b'')\n", "getattr"),
    ("__import__(name)\n", "module importé"),
    ("import importlib\nimportlib.import_module(name)\n", "module importé"),
    ("import nacl.secret\n", "PyNaCl"),
    ("from werkzeug.security import generate_password_hash\n", "werkzeug.security"),
])
def test_blind_spots_are_declared(code, reason):
    assert any(reason in r for r in blind(code)), blind(code)


def test_clean_code_has_no_blind_spot():
    assert blind("import hashlib\nhashlib.sha256(b'')\ngetattr(obj, name)\n") == []


def test_a_function_only_passed_around_does_not_block(analyze):
    """Paramiko passe `sha1` à du code qui s'en sert comme HMAC : on ne sait pas, on ne bloque pas."""
    finding = analyze("import hashlib\nset_cipher(engine, 16, hashlib.sha1, 12)\n")[0]
    assert (finding.rule_id, finding.blocking) == ("RV008", False)


def test_mutated_options_are_not_trusted(analyze):
    """PyJWT : le dictionnaire est remis à True avant l'appel."""
    code = ("import jwt\noptions = {'verify_signature': False}\noptions['verify_signature'] = True\n"
            "jwt.decode(t, k, algorithms=['HS256'], options=options)\n")
    assert [f.rule_id for f in analyze(code)] == ["OK001"]
    untouched = "import jwt\noptions = {'verify_signature': False}\njwt.decode(t, options=options)\n"
    assert [f.rule_id for f in analyze(untouched)] == ["CR009"]


# ── Verdict à trois niveaux ──────────────────────────────────────────────────
def project(write, tmp_path, name, content):
    write(f"p/{name}", content)
    return tmp_path / "p"


def test_complete_analysis_is_passed():
    result = scan(EXAMPLES / "pqc")
    assert (result.verdict, result.gaps) == ("passed", [])


@pytest.mark.parametrize("name, content, gap", [
    ("a.py", "exec(source)\n", "zone(s) aveugle(s)"),
    ("a.py", "def (:\n", "partiellement"),
    ("a.go", "package main\n", "non pris en charge"),
    ("cassé.ipynb", "pas du json", "partiellement"),
])
def test_incomplete_analysis_is_never_a_clean_pass(write, tmp_path, name, content, gap):
    result = scan(project(write, tmp_path, name, content))
    assert result.verdict == "partial" and result.gate.passed
    assert any(gap in g for g in result.gaps), result.gaps
    assert "réserves" in markdown.render(result)
    assert result_dict(result)["gate"]["verdict"] == "partial"


def test_dependency_folders_are_not_a_gap(write, tmp_path):
    write("p/node_modules/x.js", "eval(a)")
    write("p/a.py", "x = 1\n")
    assert scan(tmp_path / "p").verdict == "passed"


def test_fail_on_incomplete_blocks(write, tmp_path):
    folder = project(write, tmp_path, "a.py", "exec(source)\n")
    assert runner.invoke(app, [str(folder), "--no-cbom"]).exit_code == 0
    outcome = runner.invoke(app, [str(folder), "--no-cbom", "--fail-on-incomplete"])
    assert outcome.exit_code == 1 and "analyse incomplète" in " ".join(outcome.output.split())
    (folder / ".cbomscan.yml").write_text("fail_on_incomplete: true\n")
    assert runner.invoke(app, [str(folder), "--no-cbom"]).exit_code == 1


def test_blocked_wins_over_partial(write, tmp_path):
    folder = project(write, tmp_path, "a.py", "import hashlib\nhashlib.md5(b'')\nexec(source)\n")
    assert scan(folder).verdict == "blocked"


def test_blind_spots_reach_every_report(write, tmp_path):
    result = scan(project(write, tmp_path, "a.py", "exec(source)\n"))
    assert "Zones aveugles à relire : 1" in markdown.render(result)
    assert "VALIDÉ AVEC RÉSERVES" in html.render([html.scenario("x", result, "cmd")])
    document = json.loads(cbom.render(result))
    properties = {p["name"]: p["value"] for p in document["metadata"]["properties"]}
    assert (properties["cbom-scan:verdict"], properties["cbom-scan:blind-spots"]) == ("partial", "1")


# ── Plusieurs langages ensemble ──────────────────────────────────────────────
def test_mixed_project_and_slash_suppressions(write, tmp_path):
    write("p/a.py", "import hashlib\nhashlib.md5(b'')\n")
    write("p/web/b.ts", "import { createHash } from 'node:crypto';\n"
                        "// cbom-scan: ignore[CR001] reason=\"clé de cache\"\ncreateHash('md5');\ncreateHash('sha1');\n")
    write("p/src/C.java", "import java.security.MessageDigest;\nclass C { void f() throws Exception {\n"
                          "  MessageDigest.getInstance(\"MD5\"); // cbom-scan: ignore[CR001] reason=\"test\"\n} }\n")
    result = scan(tmp_path / "p")
    assert result.coverage.languages == {"Python": 1, "TypeScript": 1, "Java": 1}
    assert sorted((f.asset.path, f.rule_id) for f in result.violations) == [("a.py", "CR001"), ("web/b.ts", "CR002")]
    assert sum(f.suppressed for f in result.findings) == 2
    cbom.validate(cbom.render(result))


def test_an_unsupported_library_is_one_blind_spot_not_one_per_file(tmp_path):
    for index in range(5):
        (tmp_path / f"a{index}.py").write_text("import nacl.secret\n")
    spots = scan(tmp_path).coverage.blind_spots
    assert [s.reason for s in spots] == ["bibliothèque non analysée : PyNaCl (5 fichiers)"]
