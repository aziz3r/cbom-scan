"""Rapports produits et codes de sortie de la ligne de commande."""

import json

import pytest
from typer.testing import CliRunner

from cbomscan.cli import app
from cbomscan.reporters import cbom, html, markdown, sarif
from cbomscan.scanner import scan
from conftest import EXAMPLES

runner = CliRunner()


def invoke(*arguments):
    return runner.invoke(app, [str(a) for a in arguments])


@pytest.mark.parametrize("name, code", [("vulnerable", 1), ("transition", 0), ("pqc", 0)])
def test_exit_codes_and_valid_cbom(tmp_path, name, code):
    output = tmp_path / "cbom.json"
    result = invoke(EXAMPLES / name, "--cbom", output)
    assert result.exit_code == code, result.output
    cbom.validate(output.read_text())


def test_strict_pqc(tmp_path):
    assert invoke(EXAMPLES / "transition", "--strict-pqc", "--no-cbom").exit_code == 1
    assert invoke(EXAMPLES / "pqc", "--strict-pqc", "--no-cbom").exit_code == 0


@pytest.mark.parametrize("arguments", [
    [], ["/chemin/inexistant"], [str(EXAMPLES), "--baseline", "/inexistant.json"],
    [str(EXAMPLES), "--config", "/inexistant.yml"],
    [str(EXAMPLES), "--no-config", "--config", "x"],
])
def test_errors_exit_with_code_2(arguments):
    assert invoke(*arguments, "--no-cbom").exit_code == 2


def test_baseline_workflow(tmp_path):
    reference = tmp_path / "baseline.json"
    assert invoke(EXAMPLES / "vulnerable", "--no-cbom", "--write-baseline", reference).exit_code == 0
    assert invoke(EXAMPLES / "vulnerable", "--no-cbom", "--baseline", reference).exit_code == 0


def test_json_format_is_pure_json():
    result = invoke(EXAMPLES / "vulnerable", "--no-cbom", "--format", "json")
    assert json.loads(result.stdout)["gate"]["passed"] is False


def test_cbom_content():
    document = json.loads(cbom.render(scan(EXAMPLES / "vulnerable")))
    assert document["specVersion"] == "1.6" and document["serialNumber"].startswith("urn:uuid:")
    components = {c["name"]: c for c in document["components"]}
    md5 = components["MD5"]
    assert md5["type"] == "cryptographic-asset"
    assert md5["evidence"]["occurrences"][0]["location"] == "auth/hash.py"
    assert {"name": "cbom-scan:risk", "value": "critical"} in md5["properties"]
    aes = components["AES-256-GCM"]["cryptoProperties"]["algorithmProperties"]
    # AES-256 relève de la catégorie NIST 5, et non 1.
    assert (aes["primitive"], aes["nistQuantumSecurityLevel"]) == ("ae", 5)


def test_empty_project_cbom_is_valid(tmp_path):
    result = scan(tmp_path)
    assert result.gate.passed and result.scores.hygiene is None
    cbom.validate(cbom.render(result))


def test_sarif_structure_and_prefix():
    document = json.loads(sarif.render(scan(EXAMPLES / "vulnerable"), "examples/vulnerable"))
    run = document["runs"][0]
    declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= declared
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
    assert "examples/vulnerable/auth/hash.py" in uris


def test_hostile_file_names_are_neutralized(write, tmp_path):
    name = "p/@octocat [x](http:) | `a` <img src=x onerror=alert(1)>.py"
    write(name, "import hashlib\nhashlib.md5(b'')\n")
    write("p/<!--<script>.py", "import hashlib\nhashlib.md5(b'')\n")
    result = scan(tmp_path / "p")
    comment = markdown.render(result)
    assert "<img" not in comment and "@octocat" not in comment and "[x](http" not in comment
    page = html.render([html.scenario("x", result, "cmd")])
    assert "<img src=x" not in page and "<!--<script>" not in page
    assert page.count("</script>") == 2


def test_control_characters_are_removed_from_terminal(write, tmp_path):
    write("p/a\x1b[2Jb.py", "import hashlib\nhashlib.md5(b'')\n")
    result = invoke(tmp_path / "p", "--no-cbom")
    assert "\x1b[2J" not in result.output


def test_markdown_says_merge_allowed_is_not_pqc_ready():
    assert "ne veut pas dire prêt" in markdown.render(scan(EXAMPLES / "transition"))
