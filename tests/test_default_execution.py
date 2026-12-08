"""Lire et exécuter par défaut : détection, préparation, preuve de chaque résultat."""

import json
import shlex
import sys

import pytest
from typer.testing import CliRunner

from cbomscan.cli import app
from cbomscan.runtime import execute, merge, prepare
from cbomscan.scanner import scan

runner = CliRunner()
APP = """import hashlib


def empreinte(donnees, ancien=False):
    if ancien:
        return hashlib.sha1(donnees)
    return hashlib.sha256(donnees)
"""
TEST = "import app\n\napp.empreinte(b'x')\n"


@pytest.fixture
def automatic(monkeypatch):
    """Le comportement réel par défaut (les autres tests le coupent)."""
    monkeypatch.delenv("CBOM_STATIC_ONLY", raising=False)


def project(write, tmp_path, **files):
    for name, content in (files or {"app.py": APP, "test_app.py": TEST}).items():
        write(f"p/{name}", content)
    return tmp_path / "p"


def report(folder, tmp_path, *options):
    output = tmp_path / "report.json"
    outcome = runner.invoke(app, [str(folder), "--no-cbom", "--json-out", str(output), *options])
    return outcome, json.loads(output.read_text()) if output.exists() else None


def proofs(data):
    return {(f["algorithm"], f["proof"]) for f in data["findings"]}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="les lignes exécutées ne sont notées qu'à partir de Python 3.12")
def test_each_result_says_what_it_rests_on(write, tmp_path):
    command = f"{shlex.quote(sys.executable)} test_app.py"
    outcome, data = report(project(write, tmp_path), tmp_path, "--execute", command, "--no-sandbox")
    assert outcome.exit_code == 1
    assert proofs(data) == {("SHA-1", "lu, jamais exécuté"), ("SHA-256", "observé à l'exécution")}
    assert data["runtime"]["not_executed"] == 1
    assert "1 usage(s) cryptographique(s) jamais exécuté(s)" in data["gate"]["gaps"]


def test_a_line_that_ran_without_being_observed_is_told_apart(write, tmp_path):
    folder = project(write, tmp_path)
    result = scan(folder, runtime=[], executed_lines={"app.py": {6, 7}})
    assert result.runtime["line_executed"] == 2 and result.runtime["not_executed"] == 0


def test_without_line_data_nothing_is_called_unexecuted(write, tmp_path):
    result = scan(project(write, tmp_path), runtime=[])
    assert result.runtime["untraced"] == 2 and result.runtime["not_executed"] == 0


def test_line_log_is_only_trusted_when_tracking_was_active(tmp_path):
    log = tmp_path / "r.json"
    events = [{"language": "Python", "path": "a.py", "executed": [1, "x", 3]}]
    log.write_text(json.dumps({"tool": "cbom-trace", "format": 1, "events": events}))
    assert merge.load_lines(log) is None
    events.append({"language": "Python", "tracking": "lines"})
    log.write_text(json.dumps({"tool": "cbom-trace", "format": 1, "events": events}))
    assert merge.load_lines(log) == {"a.py": {1, 3}} and merge.load(log) == []


def test_reading_only_is_never_a_clean_pass(write, tmp_path):
    folder = project(write, tmp_path, **{"a.py": "import hashlib\nhashlib.sha256(b'')\n"})
    outcome, data = report(folder, tmp_path, "--static-only")
    assert outcome.exit_code == 0 and data["gate"]["verdict"] == "partial"
    assert "rien n'a été exécuté" in data["coverage"]["runtime_problems"][0]


def test_by_default_a_project_without_tests_is_not_validated(write, tmp_path, automatic):
    folder = project(write, tmp_path, **{"a.py": "x = 1\n"})
    outcome, data = report(folder, tmp_path)
    assert outcome.exit_code == 0 and data["gate"]["verdict"] == "partial"
    assert "aucun test détecté" in data["coverage"]["runtime_problems"][0]


def test_by_default_tests_run_in_a_prepared_image_never_on_the_host(write, tmp_path, automatic, monkeypatch):
    folder = project(write, tmp_path, **{"app.py": APP, "test_app.py": "open('ran', 'w').close()\n"})

    def unavailable(*arguments, **keywords):
        raise execute.ExecutionError("Docker introuvable")

    monkeypatch.setattr(execute, "build_image", unavailable)
    monkeypatch.setattr(execute, "on_host", lambda *a: pytest.fail("exécution sur la machine"))
    outcome, data = report(folder, tmp_path)
    assert outcome.exit_code == 1 and not (folder / "ran").exists()  # SHA-1 lu : toujours bloquant
    assert "exécution impossible : Docker introuvable" in data["coverage"]["runtime_problems"][0]
    assert data["gate"]["verdict"] == "blocked"


def test_when_asked_explicitly_a_failure_is_an_error(write, tmp_path, monkeypatch):
    monkeypatch.setattr(execute, "_docker", lambda *a, **k: (_ for _ in ()).throw(
        execute.ExecutionError("Docker introuvable")))
    outcome, _ = report(project(write, tmp_path), tmp_path, "--execute", "true")
    assert outcome.exit_code == 2


@pytest.mark.parametrize("options", [["--static-only", "--execute", "true"], ["--static-only", "--no-sandbox"]])
def test_contradictory_options_are_refused(write, tmp_path, options):
    assert report(project(write, tmp_path), tmp_path, *options)[0].exit_code == 2


@pytest.mark.parametrize("files, command", [
    ({"test_a.py": ""}, prepare.PYTEST),
    ({"pkg/tests/a_test.py": ""}, prepare.PYTEST),
    ({"package.json": '{"scripts": {"test": "jest"}}'}, "npm test"),
    ({"package.json": '{"scripts": {"test": "echo \\"Error: no test specified\\" && exit 1"}}'}, None),
    ({"a.py": "", "node_modules/x/test_x.py": ""}, None),
])
def test_test_command_detection(write, tmp_path, files, command):
    assert prepare.detect_command(project(write, tmp_path, **files)) == command


PYPROJECT = """[project]
name = "x"
[project.optional-dependencies]
crypto = ["cryptography"]
docs = ["sphinx"]
[dependency-groups]
base = ["coverage"]
tests = [{include-group = "base"}, "pytest>=8", "--index-url=http://evil", "a\\nRUN evil"]
"""


def test_the_image_installs_declared_dependencies(write, tmp_path):
    folder = project(write, tmp_path, **{"pyproject.toml": PYPROJECT, "requirements.txt": "requests\n",
                                         "requirements;evil.txt": "x\n"})
    content = prepare.dockerfile(folder)
    assert "-r requirements.txt" in content and "'.[crypto]'" in content
    assert "coverage 'pytest>=8'" in content
    assert "evil" not in content and "sphinx" not in content and content.count("\nRUN ") == 1


def test_the_image_is_rebuilt_only_when_dependencies_change(write, tmp_path):
    folder = project(write, tmp_path, **{"requirements.txt": "requests\n", "a.py": "x = 1\n"})
    first = prepare.image_tag(folder)
    write("p/a.py", "x = 2\n")
    assert prepare.image_tag(folder) == first
    write("p/requirements.txt", "requests==2\n")
    assert prepare.image_tag(folder) != first
