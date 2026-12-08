"""Valeurs inventées : elles atteignent des branches, mais ne bloquent ni n'effacent rien."""

import ast
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cbomscan.cli import app
from cbomscan.config import Config
from cbomscan.models import Asset
from cbomscan.runtime import execute, merge
from cbomscan.scanner import scan

HOOKS = Path(execute.__file__).parent / "hooks"
IMAGE = "python:3.12-slim"
APP = """import hashlib
import os


def sauvegarder(fichier, client):
    if client.ancien:
        return hashlib.md5(fichier)
    return None


def signer(donnees, mode):
    if mode == "legacy-v1":
        return hashlib.sha1(donnees)
    if os.environ.get("NIVEAU") == "strict":
        return hashlib.sha512(donnees)
    return None


class Coffre:
    def __init__(self, version=2):
        self.version = version

    def empreinte(self, donnees: bytes):
        if self.version < 2:
            return hashlib.md5(donnees)
        return None


async def lointain(options):
    if options["niveau"] == 7:
        return hashlib.sha384(b"")


def impossible(x):
    if len(x) > 10 and len(x) < 5:
        return hashlib.sha224(x)


def bloque(x):
    while x == "boucle":
        pass
    return hashlib.sha3_256(b"")
"""
WANTED = [7, 13, 15, 25, 31, 36, 42]

spec = importlib.util.spec_from_file_location("explorer", HOOKS / "_cbom_explore.py")
explorer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(explorer)


def reached(tmp_path, source=APP, wanted=WANTED, seconds=40):
    """Lance l'explorateur sur un code écrit par nous, hors conteneur."""
    (tmp_path / "app.py").write_text(source)
    log = tmp_path / "events.jsonl"
    log.touch()
    targets = json.dumps([["app.py", line] for line in wanted])
    subprocess.run([sys.executable, str(HOOKS / "_cbom_explore.py")], cwd=tmp_path, check=True, timeout=seconds + 30,
                   env={"CBOM_TARGETS": targets, "CBOM_TRACE_FILE": str(log), "CBOM_EXPLORE_SECONDS": str(seconds)})
    events = [json.loads(line) for line in log.read_text().splitlines()]
    return {line for e in events for line in e.get("executed", [])}


def test_branches_are_reached_from_what_the_code_compares(tmp_path):
    found = reached(tmp_path)
    assert {7, 13, 15, 25, 31, 42} <= found
    assert 36 not in found  # branche réellement impossible : jamais déclarée atteinte


def test_a_hanging_or_exiting_module_does_not_stop_the_exploration(tmp_path):
    (tmp_path / "hang.py").write_text("while True:\n    pass\n")
    (tmp_path / "leave.py").write_text("import sys\nsys.exit(3)\n")
    (tmp_path / "app.py").write_text("def f(a):\n    return 1\n")
    log = tmp_path / "events.jsonl"
    log.touch()
    targets = json.dumps([["app.py", 2], ["hang.py", 1], ["leave.py", 1]])
    subprocess.run([sys.executable, str(HOOKS / "_cbom_explore.py")], cwd=tmp_path, check=True, timeout=60,
                   env={"CBOM_TARGETS": targets, "CBOM_TRACE_FILE": str(log), "CBOM_EXPLORE_SECONDS": "30"})
    assert '"path": "app.py"' in log.read_text()


def test_constants_and_attributes_are_read_from_the_code():
    tree = ast.parse(APP)
    owner, node = explorer.enclosing(tree, 25)
    assert (owner.name, node.name) == ("Coffre", "empreinte")
    assert "legacy-v1" in explorer.constants(explorer.enclosing(tree, 13)[1])
    assert explorer.accesses(explorer.enclosing(tree, 7)[1], "client") == (["ancien"], [])
    assert explorer.environment_names(tree) == ["NIVEAU"]
    assert explorer.enclosing(tree, 1) is None


GUARDED = """import hashlib

try:
    import json
except ImportError:
    json = None

if json is not None:
    class Lecteur:
        def lire(self, jwk):
            obj = json.loads(jwk) if isinstance(jwk, str) else jwk
            if obj.get("kty") == "OKP" and obj.get("crv") == "Ed25519":
                return hashlib.sha1(b"")
"""


def test_classes_under_if_and_expected_dictionaries_are_handled(tmp_path):
    assert 13 in reached(tmp_path, GUARDED, [13])


def project(write, tmp_path):
    write("p/app.py", "import hashlib\ndef f(nom):\n    if nom:\n        return hashlib.new(nom, b'')\n")
    return tmp_path / "p"


def test_what_invented_values_find_never_blocks_nor_replaces(write, tmp_path):
    folder = project(write, tmp_path)
    invented = [Asset("MD5", "app.py", 4, source="runtime")]
    result = scan(folder, runtime=[], executed_lines={"app.py": {1, 2}}, generated=invented,
                  generated_lines={"app.py": {4}}, strict_pqc=True, min_score=100)
    rules = {(f.rule_id, f.asset.algorithm) for f in result.findings}
    assert rules == {("RV004", "unknown"), ("GN002", "MD5")}  # l'inconnue reste, rien n'est remplacé
    assert result.violations == [] and result.runtime["reached_by_generation"] == 1
    assert result.runtime["not_executed"] == 0 and result.scores.hygiene == 98


def test_disabling_the_rule_drops_the_discoveries_instead_of_blocking(write, tmp_path):
    result = scan(project(write, tmp_path), Config(disabled_rules=["GN002"]), runtime=[],
                  generated=[Asset("MD5", "app.py", 4, source="runtime")])
    assert [f.asset.algorithm for f in result.findings] == ["unknown"] and result.violations == []


def test_a_line_not_reached_stays_unexecuted(write, tmp_path):
    result = scan(project(write, tmp_path), runtime=[], executed_lines={}, generated_lines={"app.py": {99}})
    assert result.runtime["not_executed"] == 1 and result.runtime["reached_by_generation"] == 0


def test_known_algorithm_is_not_reported_twice():
    static = [Asset("MD5", "a.py", 3)]
    only, summary = merge.merge(static, [], {}, [Asset("MD5", "a.py", 4, source="runtime")], {})
    assert only == [] and summary["found_by_generation"] == 0


@pytest.mark.parametrize("options", [["--no-sandbox"], ["--no-explore", "--sandbox", "x"]])
def test_functions_are_never_called_on_the_host_nor_when_refused(write, tmp_path, monkeypatch, options):
    folder = project(write, tmp_path)
    write("p/test_app.py", "import app\n")
    monkeypatch.setattr(execute, "explore", lambda *a: pytest.fail("exploration lancée"))
    monkeypatch.setattr(execute, "execute", lambda *a, **k: execute.Observation(
        [], 0, [], {}, None if k["host"] else "x"))
    assert CliRunner().invoke(app, [str(folder), "--no-cbom", *options]).exit_code == 0


def sandbox_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


@pytest.mark.skipif(not sandbox_available(), reason=f"Docker ou l'image {IMAGE} absent")
def test_exploration_runs_in_the_container_and_leaves_the_project_alone(write, tmp_path):
    write("p/app.py", "import hashlib\ndef efface(chemin):\n    open('cree', 'w').close()\n"
                      "    return hashlib.md5(b'')\n")
    found = execute.explore(tmp_path / "p", [("app.py", 4)], IMAGE, 30)
    assert 4 in found.lines["app.py"]
    assert {e["algorithm"] for e in found.events} == {"md5"}
    assert not (tmp_path / "p" / "cree").exists()
