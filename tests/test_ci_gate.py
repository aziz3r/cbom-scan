"""Le contrôle de PR, testé sur de vrais dépôts Git temporaires."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from conftest import ROOT

LEGACY = "import hashlib\nhashlib.md5(b'ancien')\n"
NEW_BAD = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "rsa.generate_private_key(65537, 1024)\n")


def git(repo: Path, *arguments: str) -> str:
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    command = ["git", "-c", "user.name=test", "-c", "user.email=test@example.invalid", *arguments]
    return subprocess.run(command, cwd=repo, env=environment, check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo with space"
    path.mkdir()
    git(path, "init", "-q")
    (path / "legacy.py").write_text(LEGACY)
    git(path, "add", "-A")
    git(path, "commit", "-qm", "base")
    return path


def current_scanner(tmp_path: Path) -> Path:
    """Un « cbom-scan » qui exécute les sources, jamais une copie installée restée en arrière.

    « -P » : le dépôt analysé n'entre pas dans le chemin des imports.
    """
    folder = tmp_path / "tools"
    folder.mkdir(exist_ok=True)
    script = folder / "cbom-scan"
    script.write_text(f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(ROOT / 'src'))} "
                      f'exec {shlex.quote(sys.executable)} -P -m cbomscan.cli "$@"\n')
    script.chmod(0o755)
    return folder


def gate(repo: Path, tmp_path: Path, **variables):
    base = git(repo, "rev-parse", "HEAD")
    environment = {
        **os.environ,
        "PATH": f"{current_scanner(tmp_path)}{os.pathsep}{os.environ['PATH']}",
        "BASE_SHA": base, "REPORT_DIR": str(tmp_path / "reports"), **variables,
    }
    return subprocess.run(["bash", str(ROOT / "scripts" / "ci_gate.sh")], cwd=repo,
                          env=environment, capture_output=True, text=True, timeout=60)


def test_existing_debt_does_not_block(repo, tmp_path):
    (repo / "feature.py").write_text("import hashlib\nhashlib.sha256(b'ok')\n")
    outcome = gate(repo, tmp_path)
    assert outcome.returncode == 0, outcome.stdout + outcome.stderr
    assert "existaient déjà" in (tmp_path / "reports" / "comment.md").read_text()
    assert len(git(repo, "worktree", "list").splitlines()) == 1  # nettoyé


def test_new_violation_blocks_then_fix_passes(repo, tmp_path):
    (repo / "feature.py").write_text(NEW_BAD)
    blocked = gate(repo, tmp_path)
    assert blocked.returncode == 1, blocked.stdout + blocked.stderr
    report = json.loads((tmp_path / "reports" / "report.json").read_text())
    assert [f["rule"] for f in report["findings"] if f["blocking"] and f["status"] == "nouveau"] == ["CR005"]
    (repo / "feature.py").write_text(NEW_BAD.replace("1024", "3072"))
    assert gate(repo, tmp_path).returncode == 0


def test_pull_request_cannot_exclude_its_own_files(repo, tmp_path):
    (repo / "feature.py").write_text(NEW_BAD)
    (repo / ".cbomscan.yml").write_text("exclude: [feature.py]\ndisabled_rules: [CR005]\n")
    assert gate(repo, tmp_path).returncode == 1


def test_base_configuration_is_applied(repo, tmp_path):
    (repo / ".cbomscan.yml").write_text("disabled_rules: [CR005]\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "config")
    (repo / "feature.py").write_text(NEW_BAD)
    assert gate(repo, tmp_path).returncode == 0


def test_new_directory_is_entirely_new(repo, tmp_path):
    (repo / "service").mkdir()
    (repo / "service" / "a.py").write_text(NEW_BAD)
    assert gate(repo, tmp_path, SCAN_PATH="service").returncode == 1


@pytest.mark.parametrize("variables", [
    {"BASE_SHA": "--help"}, {"BASE_SHA": "0" * 40}, {"SCAN_PATH": "../ailleurs"},
    {"SCAN_PATH": "/etc"}, {"MIN_SCORE": "abc"},
])
def test_invalid_input_fails_closed(repo, tmp_path, variables):
    assert gate(repo, tmp_path, **variables).returncode == 2


@pytest.mark.parametrize("path", ["action.yml", ".github/workflows/ci.yml", "docs/workflows/cbom-gate.yml"])
def test_yaml_files_parse(path):
    assert yaml.safe_load((ROOT / path).read_text())


def test_action_never_interpolates_inputs_into_shell():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    for step in action["runs"]["steps"]:
        assert "${{" not in step.get("run", ""), step.get("name")
