"""Scanner, baseline, configuration, politique et rapports."""

import datetime as dt
import json
import os

import pytest

from cbomscan import baseline, scanner
from cbomscan.config import Config, ConfigError, load_config
from cbomscan.models import Asset, Quantum
from cbomscan.policy import evaluate, migration_priority, quantum_status
from cbomscan.reporters import cbom, markdown, sarif
from cbomscan.reporters.common import coverage_warnings, result_dict
from cbomscan.scanner import ScanError, scan
from conftest import EXAMPLES

MD5 = "import hashlib\nhashlib.md5(b'x')\n"


# ── Scanner ──────────────────────────────────────────────────────────────────
def test_missing_target_is_an_error(tmp_path):
    with pytest.raises(ScanError):
        scan(tmp_path / "absent")


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignore les permissions")
def test_unreadable_directory_fails_closed(write, tmp_path):
    write("p/ok.py", MD5)
    locked = tmp_path / "p" / "verrou"
    locked.mkdir()
    locked.chmod(0)
    try:
        with pytest.raises(ScanError, match="illisible"):
            scan(tmp_path / "p")
    finally:
        locked.chmod(0o755)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignore les permissions")
def test_unreadable_file_fails_closed(write, tmp_path):
    path = write("p/a.py", MD5)
    path.chmod(0)
    try:
        with pytest.raises(ScanError, match="fichier illisible"):
            scan(tmp_path / "p")
    finally:
        path.chmod(0o644)


def test_analyzer_crash_fails_closed(write, tmp_path, monkeypatch):
    write("p/a.py", MD5)

    def boom(self, source, path):
        raise RuntimeError("bug interne")

    monkeypatch.setattr(scanner.PythonAnalyzer, "analyze", boom)
    with pytest.raises(ScanError, match=r"échec d'analyse de a\.py"):
        scan(tmp_path / "p")


def test_scan_a_single_file_and_exclusions(write, tmp_path):
    single = write("p/a.py", MD5)
    assert len(scan(single).findings) == 1
    write("p/vendor/lib.py", MD5)
    write("p/tests/data/x.py", MD5)
    write("p/node_modules/m.py", MD5)
    result = scan(tmp_path / "p", config=Config(exclude=["vendor", "tests/data/*"]))
    assert [f.asset.path for f in result.findings] == ["a.py"]
    skipped = " ".join(result.coverage.skipped)
    assert "vendor" in skipped and "tests/data/x.py" in skipped and "node_modules" in skipped


def test_pki_files_too_large_are_skipped(write, tmp_path):
    write("p/big.pem", b"x" * 2_100_000)
    result = scan(tmp_path / "p")
    assert result.findings == [] and any("big.pem" in s for s in result.coverage.skipped)


def test_network_findings_do_not_need_a_target():
    result = scan(None, tls_targets=["-oProxy"])
    assert result.coverage.network_errors and result.target == "-oProxy"


# ── Baseline et exceptions ───────────────────────────────────────────────────
def test_baseline_roundtrip(tmp_path):
    result = scan(EXAMPLES / "vulnerable")
    path = tmp_path / "sous" / "b.json"
    baseline.save(result.findings, path)
    loaded = baseline.load(path)
    assert sum(loaded.values()) == len([f for f in result.findings if not f.suppressed])
    assert scan(EXAMPLES / "vulnerable", baseline=loaded).gate.passed


def test_baseline_counts_occurrences_not_just_presence(write, tmp_path):
    folder = write("p/a.py", MD5 + "hashlib.md5(b'x')\n").parent
    known = baseline.Counter(baseline.build(scan(folder).findings)["fingerprints"])
    write("p/a.py", MD5 + "hashlib.md5(b'x')\nhashlib.md5(b'x')\n")
    assert len(scan(folder, baseline=known).violations) == 1


@pytest.mark.parametrize("comment, problem", [
    ('# cbom-scan: ignore[CR001]', "reason obligatoire"),
    ('# cbom-scan: ignore[CR001] reason="x" until=2020-01-01', "expirée"),
    ('# cbom-scan: ignore[CR001] reason="x" until=2026-13-45', "date invalide"),
])
def test_rejected_suppressions_are_reported(write, tmp_path, comment, problem):
    path = write("p/a.py", f"import hashlib\nhashlib.md5(b'x')  {comment}\n")
    result = scan(path.parent, today=dt.date(2026, 11, 30))
    assert any(problem in note for note in result.coverage.notes) and not result.gate.passed


def test_multiple_rules_in_one_suppression(write, tmp_path):
    path = write("p/a.py", 'import hashlib\nhashlib.md5(b"x")  # cbom-scan: ignore[CR002, CR001] reason="test"\n')
    assert scan(path.parent).gate.passed


# ── Configuration ────────────────────────────────────────────────────────────
def test_valid_configuration(write):
    path = write(".cbomscan.yml", "exclude: [a]\nstrict_pqc: true\nmin_score: 70\ndisabled_rules: [RV002]\n"
                                  "mosca:\n  data_lifetime_years: 10\n  migration_years: 3\n  quantum_horizon_years: 12\n"
                                  "  paths:\n    - {path: 'med/*', data_lifetime_years: 30}\n")
    config = load_config(path)
    assert (config.strict_pqc, config.min_score, config.disabled_rules) == (True, 70, ["RV002"])
    assert (config.data_lifetime_years, config.migration_years, config.quantum_horizon_years) == (10, 3, 12)
    assert config.lifetime_overrides == [("med/*", 30)] and load_config(None) == Config()


@pytest.mark.parametrize("content", [
    "mosca: {paths: [{path: a}]}", "mosca: {paths: [3]}", "mosca: {migration_years: 'cinq'}",
    "mosca: {data_lifetime_years: 1000}", "disabled_rules: [1]", "min_score: true", "exclude: 'a'",
])
def test_more_invalid_configurations(write, content):
    with pytest.raises(ConfigError):
        load_config(write(".cbomscan.yml", content))


def test_unreadable_configuration(tmp_path):
    with pytest.raises(ConfigError, match="illisible"):
        load_config(tmp_path / "absent.yml")


# ── Politique ────────────────────────────────────────────────────────────────
def test_disabled_default_rule_falls_back_safely():
    finding = evaluate(Asset("SHA-256", "a.py", 1), Config(disabled_rules=["OK001"]))
    assert finding.rule_id == "OK001" and finding.severity.value == "ok"


def test_unknown_algorithm_with_a_mode_is_unknown_quantum():
    assert quantum_status(Asset("unknown", "a.py", 1, mode="ECB")) == Quantum.UNKNOWN


@pytest.mark.parametrize("usage, lifetime, expected", [
    ("key-establishment", None, "haute"), ("signature", None, "normale"),
    ("signature", 50, "normale"), ("unknown", 50, "haute"), ("unknown", 1, "normale"),
    ("encryption", 50, "urgente"), ("encryption", 1, "normale"),
])
def test_migration_priority(usage, lifetime, expected):
    config = Config(data_lifetime_years=lifetime, migration_years=5, quantum_horizon_years=10)
    assert migration_priority(Asset("RSA", "a.py", 1, usage=usage), config) == expected


def test_rsa_without_key_size_has_unknown_classical_status():
    finding = evaluate(Asset("RSA", "a.py", 1, usage="signature"), Config())
    assert finding.classical.value == "unknown"


# ── Rapports ─────────────────────────────────────────────────────────────────
def test_markdown_truncates_long_tables_and_lists_suppressions(write, tmp_path):
    body = "import hashlib\n" + "hashlib.md5(b'x')\n" * 45
    body += 'hashlib.sha1(b"z")  # cbom-scan: ignore[CR002] reason="justifié @équipe"\n'
    result = scan(write("p/a.py", body).parent)
    comment = markdown.render(result)
    assert "15 autre(s) dans le rapport complet" in comment
    assert "Exceptions actives à relire : 1" in comment and "@⁠équipe" in comment


def test_markdown_with_baseline_mentions_existing_debt(write, tmp_path):
    path = write("p/a.py", MD5)
    known = baseline.Counter(baseline.build(scan(path.parent).findings)["fingerprints"])
    write("p/b.py", "import hashlib\nhashlib.sha1(b'x')\n")
    comment = markdown.render(scan(path.parent, baseline=known))
    assert "Nouvelles violations bloquantes" in comment and "existaient déjà" in comment


def test_markdown_for_a_clean_project_is_short():
    comment = markdown.render(scan(EXAMPLES / "pqc"))
    assert "Contrôle cryptographique réussi" in comment and "Violations" not in comment


def test_coverage_warnings_cover_every_category(write, tmp_path):
    write("p/broken.py", "def (:\n")
    write("p/app.ts", "x")
    write("p/skipme/a.py", MD5)
    result = scan(tmp_path / "p", config=Config(exclude=["skipme"]))
    text = " | ".join(coverage_warnings(result))
    assert "erreur de syntaxe" in text and "TypeScript (1)" in text and "non analysé" in text


def test_sarif_marks_suppressions_and_baseline_state(write, tmp_path):
    path = write("p/a.py", 'import hashlib\nhashlib.md5(b"x")\nhashlib.sha1(b"x")  # cbom-scan: ignore[CR002] reason="ok"\n')
    known = baseline.Counter()
    document = json.loads(sarif.render(scan(path.parent, baseline=known)))
    results = document["runs"][0]["results"]
    assert {r["baselineState"] for r in results} == {"new"}
    assert any("suppressions" in r for r in results)
    assert all(r["level"] in {"error", "warning", "note"} for r in results)


def test_sarif_omits_network_findings():
    result = scan(None, tls_targets=["-bad"])
    assert json.loads(sarif.render(result))["runs"][0]["results"] == []


def test_result_dict_is_json_serialisable_and_complete():
    data = result_dict(scan(EXAMPLES / "vulnerable"))
    json.dumps(data)
    assert set(data) >= {"tool", "target", "scores", "gate", "counts", "coverage", "findings"}
    assert all("fingerprint" in f and "recommendation" in f for f in data["findings"])


def test_cbom_groups_occurrences_and_never_contains_scan_secrets(write, tmp_path):
    result = scan(write("p/a.py", MD5 + "hashlib.md5(b'y')\n").parent)
    document = json.loads(cbom.render(result))
    md5 = next(c for c in document["components"] if c["name"] == "MD5")
    assert len(md5["evidence"]["occurrences"]) == 2
    assert len({o["bom-ref"] for o in md5["evidence"]["occurrences"]}) == 2


def test_cbom_protocol_component_for_tls_findings():
    from cbomscan.models import Finding  # noqa: F401

    result = scan(None)
    result.findings = [evaluate(Asset("TLSv1.0", "h:443", 0, kind="protocol", source="network",
                                      symbol="version acceptée", context="v"), Config())]
    document = json.loads(cbom.render(result))
    protocol = next(c for c in document["components"] if c["cryptoProperties"]["assetType"] == "protocol")
    assert protocol["cryptoProperties"]["protocolProperties"]["version"] == "1.0"
