import datetime as dt

import pytest

from cbomscan import baseline
from cbomscan.config import Config, ConfigError, load_config
from cbomscan.policy import catalog, ruleset
from cbomscan.scanner import scan
from cbomscan.scoring import hygiene_score, pqc_score

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, {})\n"
MD5 = "import hashlib\nhashlib.md5(b'x')\n"


def test_rules_and_catalog_are_consistent():
    for rule in ruleset()["rules"]:
        for name in rule["when"].get("algorithm", []):
            assert name in catalog(), f"{rule['id']} cite {name}, absent du catalogue"
        if isinstance(rule["recommendation"], dict):
            assert "default" in rule["recommendation"]
    assert ruleset()["rules"][-1]["when"] == {}


def test_strict_pqc_blocks_quantum_vulnerable(analyze):
    assert not analyze(RSA.format(3072))[0].blocking
    assert analyze(RSA.format(3072), strict=True)[0].blocking


def test_good_assets_never_compensate_a_critical(analyze):
    findings = analyze(MD5 + "hashlib.sha256(b'x')\n" * 200)
    assert hygiene_score(findings) == 49


def test_no_asset_is_not_evaluable():
    assert hygiene_score([]) is None and pqc_score([]) is None


def test_symmetric_assets_do_not_inflate_pqc_score(analyze):
    findings = analyze(RSA.format(3072) + "import hashlib\n" + "hashlib.sha256(b'x')\n" * 50)
    assert pqc_score(findings) == 0


def test_repetition_is_dampened_and_capped(analyze):
    one = analyze("import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)\n")
    many = analyze("import hmac, hashlib\n" + "hmac.new(k, m, hashlib.sha1)\n" * 100)
    assert hygiene_score(one) == 93 and hygiene_score(many) == 86


def test_mosca_priority(analyze):
    code = ("from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "x25519.X25519PrivateKey.generate()\n")
    long_lived = Config(data_lifetime_years=20, migration_years=5, quantum_horizon_years=10)
    short_lived = Config(data_lifetime_years=1, migration_years=2, quantum_horizon_years=10)
    assert analyze(code, long_lived)[0].priority == "urgente"
    assert analyze(code, short_lived)[0].priority == "normale"
    override = Config(data_lifetime_years=1, migration_years=2, lifetime_overrides=[("app.py", 30)])
    assert analyze(code, override)[0].priority == "urgente"


@pytest.mark.parametrize("content", [
    "strict_pcq: true", "min_score: 200", "exclude: tests", "- a\n- b",
    "strict_pqc: 'false'", "mosca: {horizon: 3}", "a: [",
])
def test_invalid_config_is_rejected(write, content):
    with pytest.raises(ConfigError):
        load_config(write(".cbomscan.yml", content))


def test_baseline_survives_moved_lines_but_not_new_or_weaker_usage(write, tmp_path):
    source = write("project/app.py", RSA.format(3072) + MD5)
    known = baseline.Counter(baseline.build(scan(source.parent).findings)["fingerprints"])

    write("project/app.py", "# nouveau commentaire\n\n\n" + RSA.format(3072) + MD5)
    moved = scan(source.parent, baseline=known)
    assert moved.gate.passed and all(f.status == "existing" for f in moved.findings)

    write("project/app.py", RSA.format(1024) + MD5)
    weaker = scan(source.parent, baseline=known)
    assert [f.rule_id for f in weaker.violations] == ["CR005"]

    write("project/app.py", RSA.format(3072) + MD5 + "hashlib.md5(b'x')\n")
    duplicated = scan(source.parent, baseline=known)
    assert [f.rule_id for f in duplicated.violations] == ["CR001"]


@pytest.mark.parametrize("comment, suppressed", [
    ('# cbom-scan: ignore[CR001] reason="clé de cache"', True),
    ('# cbom-scan: ignore[CR001] reason="clé de cache" until=2999-01-01', True),
    ('# cbom-scan: ignore[CR001] reason="ancien" until=2020-01-01', False),
    ('# cbom-scan: ignore[CR001]', False),
    ('# cbom-scan: ignore[CR001] reason="  "', False),
    ('# cbom-scan: ignore[CR002] reason="autre règle"', False),
])
def test_inline_suppression(write, comment, suppressed):
    path = write("p/app.py", f"import hashlib\nhashlib.md5(b'x')  {comment}\n")
    result = scan(path.parent, today=dt.date(2026, 11, 30))
    assert result.findings[0].suppressed is suppressed
    assert result.gate.passed is suppressed


def test_suppression_on_previous_comment_line(write):
    path = write("p/app.py", 'import hashlib\n# cbom-scan: ignore[CR001] reason="x"\nhashlib.md5(b"")\n')
    assert scan(path.parent).gate.passed


def test_suppression_does_not_leak_from_previous_code_line(write):
    path = write("p/app.py", 'import hashlib\nhashlib.md5(b"")  # cbom-scan: ignore[CR001] reason="x"\n'
                             'hashlib.md5(b"2")\n')
    assert len(scan(path.parent).violations) == 1


def test_symlinks_are_not_followed(write, tmp_path):
    outside = write("outside/secret.py", MD5)
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / "link.py").symlink_to(outside)
    (tmp_path / "project" / "linkdir").symlink_to(outside.parent, target_is_directory=True)
    result = scan(tmp_path / "project")
    assert result.findings == [] and len(result.coverage.skipped) == 2


def test_coverage_reports_what_was_not_analyzed(write, tmp_path):
    write("p/web.ts", "x")
    write("p/huge.py", b"#" * 2_100_000)
    write("p/broken.py", "def (:\n")
    coverage = scan(tmp_path / "p").coverage
    assert coverage.unsupported == {"TypeScript": 1}
    assert coverage.parse_errors == ["broken.py"]
    assert any("huge.py" in s for s in coverage.skipped)


def test_min_score_gate(write):
    path = write("p/app.py", "import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)\n")
    assert scan(path.parent, min_score=90).gate.passed
    assert not scan(path.parent, min_score=95).gate.passed
