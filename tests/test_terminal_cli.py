"""Rendu terminal et interface en ligne de commande."""

import io
import json

from rich.console import Console
from typer.testing import CliRunner

from cbomscan import baseline
from cbomscan.cli import app
from cbomscan.reporters import terminal
from cbomscan.scanner import scan
from conftest import EXAMPLES

runner = CliRunner()


def render(result, width=140):
    console = Console(file=io.StringIO(), width=width, force_terminal=False, highlight=False)
    terminal.render(result, console)
    return console.file.getvalue()


def project(write, tmp_path, **files):
    for name, content in files.items():
        write(f"p/{name}.py", content)
    return tmp_path / "p"


# ── Terminal ──────────────────────────────────────────────────────────────────
def test_wide_table_shows_everything_that_matters():
    text = render(scan(EXAMPLES / "vulnerable"))
    for expected in ("CRITIQUE", "CR010", "MD5", "auth/hash.py:7", "Argon2id", "BLOQUÉ (code 1)",
                     "Hygiène actuelle", "Préparation PQC", "priorité haute"):
        assert expected in text


def test_narrow_terminal_uses_cards_without_losing_information():
    text = render(scan(EXAMPLES / "vulnerable"), width=70)
    assert "CRITIQUE CR010" in text and "auth/hash.py:7" in text and "RSA-1024" in text and "BLOQUÉ" in text
    assert "Gravité" not in text  # pas d'en-tête de tableau


def test_passing_scan_with_remaining_quantum_usage_says_so():
    text = render(scan(EXAMPLES / "transition"))
    assert "VALIDÉ (code 0)" in text and "restent vulnérables au quantique" in text


def test_pqc_scan_has_no_warning():
    text = render(scan(EXAMPLES / "pqc"))
    assert "VALIDÉ" in text and "vulnérables" not in text and "100/100" in text


def test_empty_project(tmp_path):
    text = render(scan(tmp_path))
    assert "Aucun actif" in text and "non évaluable" in text


def test_baseline_and_suppression_are_visible(write, tmp_path):
    folder = project(write, tmp_path, a="import hashlib\nhashlib.md5(b'')\nhashlib.sha1(b'')"
                                        "  # cbom-scan: ignore[CR002] reason=\"cache\"\n")
    known = baseline.Counter()
    text = render(scan(folder, baseline=known))
    assert "nouveau" in text and "exception" in text and "Exception : cache" in text


def test_long_coverage_list_is_truncated(write, tmp_path):
    for index in range(20):
        write(f"p/c{index}.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    text = render(scan(tmp_path / "p"))
    assert "Couverture et limites" in text and "8 autre(s), voir --json-out" in text


def test_hide_ok_filters_conforming_assets():
    result = scan(EXAMPLES / "pqc")
    console = Console(file=io.StringIO(), width=140, highlight=False)
    terminal.render(result, console, show_all=False)
    assert "Aucun actif cryptographique à afficher" in console.file.getvalue()


# ── CLI ───────────────────────────────────────────────────────────────────────
def invoke(*arguments, **kwargs):
    return runner.invoke(app, [str(a) for a in arguments], **kwargs)


def test_version_and_help():
    assert invoke("--version").stdout.strip().startswith("cbom-scan ")
    assert "Codes de sortie" in invoke("-h").stdout


def test_markdown_format_and_files(tmp_path):
    out = tmp_path / "out"
    result = invoke(EXAMPLES / "vulnerable", "--no-cbom", "--format", "markdown",
                    "--markdown", out / "c.md", "--sarif", out / "s.sarif", "--json-out", out / "r.json",
                    "--html", out / "r.html")
    assert result.exit_code == 1
    assert result.stdout.startswith("<!-- cbom-scan-report -->")
    assert (out / "c.md").read_text() == result.stdout
    assert json.loads((out / "s.sarif").read_text())["version"] == "2.1.0"
    assert json.loads((out / "r.json").read_text())["gate"]["passed"] is False
    assert "<title>Rapport CBOM</title>" in (out / "r.html").read_text()


def test_sarif_prefix_is_deduced_from_working_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(EXAMPLES.parent)
    invoke("examples/vulnerable", "--no-cbom", "--sarif", tmp_path / "s.sarif")
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in json.loads((tmp_path / "s.sarif").read_text())["runs"][0]["results"]}
    assert "examples/vulnerable/auth/hash.py" in uris
    invoke("examples/vulnerable/auth/hash.py", "--no-cbom", "--sarif", tmp_path / "t.sarif")
    assert "examples/vulnerable/hash.py" not in (tmp_path / "t.sarif").read_text()


def test_explicit_sarif_prefix(tmp_path):
    invoke(EXAMPLES / "vulnerable", "--no-cbom", "--sarif", tmp_path / "s.sarif", "--sarif-prefix", "monorepo/svc")
    assert "monorepo/svc/auth/hash.py" in (tmp_path / "s.sarif").read_text()


def test_scan_a_single_file():
    assert invoke(EXAMPLES / "vulnerable" / "auth" / "hash.py", "--no-cbom").exit_code == 1


def test_exclude_option_and_hide_ok():
    assert invoke(EXAMPLES / "vulnerable", "--no-cbom", "--exclude", "auth/*", "--exclude", "core/*").exit_code == 0
    assert "CONFORME" not in invoke(EXAMPLES / "pqc", "--no-cbom", "--hide-ok").stdout


def test_min_score_gate_from_cli():
    assert invoke(EXAMPLES / "transition", "--no-cbom", "--min-score", "100").exit_code == 0
    result = invoke(EXAMPLES / "vulnerable", "--no-cbom", "--min-score", "90")
    assert result.exit_code == 1 and "sous le seuil de 90" in " ".join(result.stdout.split())


def test_config_file_is_discovered_in_the_scanned_folder(write, tmp_path):
    folder = project(write, tmp_path, a="import hashlib\nhashlib.md5(b'')\n")
    assert invoke(folder, "--no-cbom").exit_code == 1
    (folder / ".cbomscan.yml").write_text("disabled_rules: [CR001]\n")
    result = invoke(folder, "--no-cbom")
    assert result.exit_code == 0 and "Configuration :" in result.stdout
    assert invoke(folder, "--no-cbom", "--no-config").exit_code == 1


def test_invalid_config_is_an_error(write, tmp_path):
    folder = project(write, tmp_path, a="x = 1\n")
    (folder / ".cbomscan.yml").write_text("strict_pcq: true\n")
    result = invoke(folder, "--no-cbom")
    assert result.exit_code == 2 and "clés inconnues" in result.output


def test_unwritable_output_is_an_error_not_a_traceback(tmp_path):
    result = invoke(EXAMPLES / "pqc", "--cbom", tmp_path)  # un dossier, pas un fichier
    assert result.exit_code == 2 and "écriture impossible" in result.output
    assert "Traceback" not in result.output


def test_write_baseline_refuses_incomplete_network_scan(tmp_path):
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    result = invoke("--tls", f"127.0.0.1:{port}", "--write-baseline", tmp_path / "b.json", "--no-cbom")
    assert result.exit_code == 2 and not (tmp_path / "b.json").exists()
    assert invoke("--tls", f"127.0.0.1:{port}", "--no-cbom").exit_code == 2


def test_baseline_file_format_errors(tmp_path):
    for content in ("pas du json", '{"tool": "autre"}', '{"tool":"cbom-scan","format":1,"fingerprints":[1]}',
                    '{"tool":"cbom-scan","format":2,"fingerprints":{}}'):
        (tmp_path / "b.json").write_text(content)
        assert invoke(EXAMPLES / "pqc", "--no-cbom", "--baseline", tmp_path / "b.json").exit_code == 2


def test_serve_errors():
    assert invoke("--serve", "/chemin/inexistant").exit_code == 2


def test_serve_reports_a_busy_port(tmp_path, monkeypatch):
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        result = invoke("--serve", tmp_path, "--port", sock.getsockname()[1])
    assert result.exit_code == 2 and "indisponible" in result.output
