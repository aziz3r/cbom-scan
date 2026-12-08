"""`--execute` : conteneur isolé, et jamais d'alerte bloquante effacée."""

import io
import json
import shlex
import shutil
import subprocess
import sys
import tarfile

import pytest
from typer.testing import CliRunner

from cbomscan.cli import app
from cbomscan.models import Asset
from cbomscan.runtime import execute
from cbomscan.scanner import scan

runner = CliRunner()
IMAGE = "python:3.12-slim"
APP = """import hashlib, os
hashlib.new(os.environ.get("ALGO", "md5"), b"x")
"""


def project(write, tmp_path, content=APP):
    write("p/app.py", content)
    return tmp_path / "p"


def sandbox_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0


needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason=f"Docker ou l'image {IMAGE} absent")


def run(folder, *options):
    return runner.invoke(app, [str(folder), "--no-cbom", *options])


def report(folder, tmp_path, *options):
    output = tmp_path / "report.json"
    outcome = run(folder, "--json-out", str(output), *options)
    return outcome, json.loads(output.read_text())


@pytest.mark.parametrize("options", [
    ["--execute", "true", "--sandbox", "x", "--no-sandbox"],
    ["--sandbox", "x"],  # aucun test à détecter dans ce projet
    ["--no-sandbox"],
])
def test_impossible_execution_requests_are_errors(write, tmp_path, options):
    assert run(project(write, tmp_path), *options).exit_code == 2


def test_nothing_runs_without_execute(write, tmp_path):
    folder = project(write, tmp_path, "open('ran', 'w').close()\n")
    assert run(folder).exit_code == 0 and not (folder / "ran").exists()


def test_a_configuration_file_cannot_ask_for_execution(write, tmp_path):
    folder = project(write, tmp_path)
    (folder / ".cbomscan.yml").write_text("execute: touch ran\n")
    assert run(folder).exit_code == 2 and not (folder / "ran").exists()


def test_execution_on_the_host_reveals_the_algorithm(write, tmp_path):
    outcome, data = report(project(write, tmp_path), tmp_path, "--execute", f"{shlex.quote(sys.executable)} app.py",
                           "--no-sandbox")
    assert outcome.exit_code == 1  # le MD5 choisi à l'exécution bloque
    assert [(f["algorithm"], f["source"]) for f in data["findings"]] == [("MD5", "runtime")]
    assert data["gate"]["verdict"] == "blocked" and data["coverage"]["runtime_problems"] == []


def test_a_failing_command_is_never_a_clean_pass(write, tmp_path):
    folder = project(write, tmp_path, "x = 1\n")
    outcome, data = report(folder, tmp_path, "--execute", "exit 3", "--no-sandbox")
    assert outcome.exit_code == 0 and data["gate"]["verdict"] == "partial"
    assert "code 3" in data["coverage"]["runtime_problems"][0]
    assert run(folder, "--execute", "exit 3", "--no-sandbox", "--fail-on-incomplete").exit_code == 1


def test_timeout_is_an_error(write, tmp_path):
    outcome = run(project(write, tmp_path), "--execute", "sleep 20", "--no-sandbox", "--execute-timeout", "1")
    assert outcome.exit_code == 2


def test_an_observation_never_erases_a_blocking_finding(write, tmp_path):
    folder = project(write, tmp_path, "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                      "rsa.generate_private_key(65537, 1024)\n")
    forged = Asset("RSA", "app.py", 2, key_size=4096, source="runtime", usage="unknown")
    result = scan(folder, runtime=[forged])
    assert any(f.asset.key_size == 1024 and f.blocking for f in result.findings)
    assert not result.gate.passed


def test_events_outside_the_project_are_dropped(write, tmp_path):
    forged = json.dumps({"tool": "cbom-trace", "format": 1, "events": [
        {"path": "../../etc/passwd", "line": 1, "algorithm": "md5", "api": "x"},
        {"path": "/etc/passwd", "line": 1, "algorithm": "md5", "api": "x"},
        {"path": "absent.py", "line": 1, "algorithm": "md5", "api": "x"},
        {"path": "app.py", "line": 0, "algorithm": "md5", "api": "x"}]})
    folder = project(write, tmp_path)
    (tmp_path / "forged.json").write_text(forged)
    # Le programme observé réécrit le journal : on simule en lisant directement un journal falsifié.
    events = execute.merge.load(tmp_path / "forged.json")
    assert [e for e in events if execute._inside_project(e, folder)] == []


def test_the_copy_leaves_secrets_and_local_environments_behind(write, tmp_path):
    folder = project(write, tmp_path)
    for name in (".env", ".env.local", ".git/config", "venv/pyvenv.cfg", "venv/lib.py", "dist/kept.py"):
        write(f"p/{name}", "x")
    (folder / "link").symlink_to("/etc/hosts")
    with tarfile.open(fileobj=io.BytesIO(execute.archive(folder))) as bundle:
        members = {m.name: m for m in bundle.getmembers()}
    inside = {n.removeprefix("cbom/project/") for n in members if n.startswith("cbom/project/")}
    assert inside == {"app.py", "dist", "dist/kept.py", "link"}
    assert members["cbom/project/link"].issym()  # le contenu visé n'est pas copié
    assert "cbom/tracer/hooks/sitecustomize.py" in members


@needs_sandbox
def test_sandbox_observes_without_network_nor_privileges(write, tmp_path):
    probe = APP + """import socket
assert os.getuid() != 0
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3)
except OSError:
    hashlib.sha1(b"reseau-coupe")
open("written-inside", "w").close()
"""
    folder = project(write, tmp_path, probe)
    observation = execute.execute(folder, "python3 app.py", IMAGE, timeout=120)
    assert observation.exit_code == 0 and observation.problems == []
    assert {e["algorithm"] for e in observation.events} == {"md5", "sha1"}
    assert not (folder / "written-inside").exists()


@needs_sandbox
def test_sandbox_timeout_removes_the_container(write, tmp_path):
    with pytest.raises(execute.ExecutionError, match="interrompue"):
        execute.execute(project(write, tmp_path), "sleep 60", IMAGE, timeout=3)
    left = subprocess.run(["docker", "ps", "-a", "--filter", "name=cbom-execute-", "-q"], capture_output=True)
    assert left.stdout == b""


def test_missing_image_is_an_error_not_a_pass(write, tmp_path):
    outcome = run(project(write, tmp_path), "--execute", "true", "--sandbox", "cbom-image-absente:0")
    assert outcome.exit_code == 2
