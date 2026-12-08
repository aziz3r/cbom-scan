"""La base apprise : elle apprend de l'exécution, ajoute, et ne retire jamais rien."""

import datetime as dt
import json
import shlex
import sys

import pytest
from typer.testing import CliRunner

from cbomscan import learned
from cbomscan.config import Config
from cbomscan.models import Asset
from cbomscan.scanner import scan

LIBRARY = """import hashlib


def protect(data):
    return hashlib.md5(data).hexdigest()


class Vault:
    def __init__(self):
        hashlib.sha1(b"")
"""
APP = """import os
import hashlib
from obscurelib import protect, Vault


def choisi(data):
    return getattr(hashlib, os.environ.get("ALGO", "sha1"))(data)


protect(b"x")
Vault()
choisi(b"y")
"""
runner = CliRunner()


@pytest.fixture
def project(write, tmp_path, monkeypatch):
    write("site-packages/obscurelib/__init__.py", LIBRARY)
    write("p/app.py", APP)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "site-packages"))
    return tmp_path / "p"


def run(folder, tmp_path, *options):
    from cbomscan.cli import app

    output = tmp_path / "report.json"
    outcome = runner.invoke(app, [str(folder), "--no-cbom", "--json-out", str(output), *options])
    return outcome, json.loads(output.read_text())


def execute(folder, tmp_path, *options):
    command = f"{shlex.quote(sys.executable)} app.py"
    return run(folder, tmp_path, "--execute", command, "--no-sandbox", *options)


def entries(folder):
    return {(e.kind, e.target, e.algorithm, e.status) for e in learned.load(folder / learned.FILE_NAME)}


def recalled(data):
    return {(f["rule"], f["algorithm"], f["line"], f["blocking"]) for f in data["findings"]
            if f["proof"] == "appris d'une exécution passée"}


def test_an_execution_teaches_what_reading_cannot_see(project, tmp_path):
    execute(project, tmp_path)
    assert entries(project) == {
        ("library", "obscurelib:protect", "MD5", "pending"),
        ("library", "obscurelib:Vault.__init__", "SHA-1", "pending"),
        ("function", "app.py:choisi", "SHA-1", "pending")}


def test_the_next_reading_uses_it_without_executing_and_never_blocks(project, tmp_path):
    execute(project, tmp_path)
    outcome, data = run(project, tmp_path, "--static-only")
    assert recalled(data) == {("GN003", "MD5", 10, False), ("GN003", "SHA-1", 11, False),
                              ("GN003", "SHA-1", 6, False)}  # rattaché à « def choisi »
    assert outcome.exit_code == 0 and data["gate"]["passed"]


def set_status(folder, status):
    found = learned.load(folder / learned.FILE_NAME)
    for entry in found:
        entry.status = status
    learned.save(folder / learned.FILE_NAME, found)


def test_a_confirmed_entry_is_judged_like_any_usage(project, tmp_path):
    execute(project, tmp_path)
    set_status(project, "confirmed")
    outcome, data = run(project, tmp_path, "--static-only")
    assert outcome.exit_code == 1 and ("CR001", "MD5", 10, True) in recalled(data)


def test_a_rejected_entry_is_silent_and_not_learned_again(project, tmp_path):
    execute(project, tmp_path)
    set_status(project, "rejected")
    _, data = execute(project, tmp_path)
    assert recalled(data) == set()
    assert {status for *_, status in entries(project)} == {"rejected"}


def test_a_changed_function_no_longer_blocks_on_old_evidence(project, tmp_path):
    execute(project, tmp_path)
    set_status(project, "confirmed")
    (project / "app.py").write_text(APP.replace('"sha1"))(data)', '"sha256"))(data)'))
    _, data = run(project, tmp_path, "--static-only")
    function_line = [f for f in data["findings"] if f["line"] == 6 and f["proof"].startswith("appris")]
    assert [(f["rule"], f["blocking"]) for f in function_line] == [("GN003", False)]


def test_the_base_never_removes_a_finding_from_the_code(write, tmp_path):
    write("p/a.py", "import hashlib\nfrom lib import f\nhashlib.md5(b'')\nf()\n")
    rejected = [learned.Entry("library", "lib:f", "SHA-256", "rejected")]
    result = scan(tmp_path / "p", learned=rejected)
    assert [(f.rule_id, f.blocking) for f in result.findings] == [("CR001", True)]


def test_reexports_and_aliases_are_matched(write, tmp_path):
    write("p/a.py", "import lib as l\nfrom lib.sub import protect as p\nl.protect()\np()\nother.protect()\n")
    result = scan(tmp_path / "p", learned=[learned.Entry("library", "lib._impl:protect", "MD5")])
    assert sorted(f.asset.line for f in result.findings) == [3, 4]


def test_disabling_the_rule_hides_pending_entries_only(write, tmp_path):
    write("p/a.py", "from lib import f, g\nf()\ng()\n")
    base = [learned.Entry("library", "lib:f", "MD5"), learned.Entry("library", "lib:g", "MD5", "confirmed")]
    result = scan(tmp_path / "p", Config(disabled_rules=["GN003"]), learned=base)
    assert [f.rule_id for f in result.findings] == ["CR001"]


def test_known_libraries_and_hostile_names_are_not_learned(tmp_path):
    asset = Asset("MD5", "a.py", 1, source="runtime")
    events = [{"via": "hashlib:new"}, {"via": "cryptography.x:y"}, {"via": "_internal:y"},
              {"via": "bad name:\n- status: confirmed"}, {"function": "<module>"}, {}]
    assert learned.learn(tmp_path, [(asset, e) for e in events], [], dt.date(2026, 12, 8)) == []


@pytest.mark.parametrize("path", ["tests/helpers.py", "test_a.py", "pkg/a_test.py", "conftest.py"])
def test_what_test_files_do_is_not_learned(tmp_path, path):
    asset = Asset("MD5", path, 1, source="runtime")
    assert learned.learn(tmp_path, [(asset, {"via": "obscure:f"})], [], dt.date(2026, 12, 8)) == []


def test_nothing_is_learned_when_asked_or_without_execution(project, tmp_path):
    execute(project, tmp_path, "--no-learn")
    run(project, tmp_path, "--static-only")
    assert not (project / learned.FILE_NAME).exists()


@pytest.mark.parametrize("content", ["entries: [1]", "entries:\n- kind: library\n  target: a:b\n  algorithm: MD5\n"
                                     "  status: sur\n", "!!python/object:os.system [ls]", ":"])
def test_an_invalid_file_is_an_error_not_silently_ignored(write, tmp_path, content):
    write("p/a.py", "x = 1\n")
    write(f"p/{learned.FILE_NAME}", content)
    from cbomscan.cli import app

    assert runner.invoke(app, [str(tmp_path / "p"), "--no-cbom"]).exit_code == 2
