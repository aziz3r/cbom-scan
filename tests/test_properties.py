"""Propriétés générées automatiquement (Hypothesis).

Elles cherchent ce que les exemples écrits à la main n'imaginent pas : plantages,
temps explosifs, invariants violés.
"""

import contextlib
import os
import string
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from cbomscan import baseline
from cbomscan.analyzers import tls
from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.config import ConfigError, load_config
from cbomscan.models import Severity
from cbomscan.policy import evaluate
from cbomscan.reporters import markdown
from cbomscan.reporters.common import clean
from cbomscan.scanner import scan
from cbomscan.scoring import compute, hygiene_score
from cbomscan.server import RequestError, resolve_inside
from conftest import ROOT
from test_metamorphic import CASES, spellings

CORPUS = sorted((ROOT / "benchmarks" / "corpus").glob("*.py"))
# Déterministe par défaut : un échec en CI se rejoue à l'identique. CBOM_FUZZ_EXAMPLES=5000 pour explorer.
SETTINGS = settings(max_examples=int(os.environ.get("CBOM_FUZZ_EXAMPLES", "150")), deadline=None,
                    derandomize="CBOM_FUZZ_EXAMPLES" not in os.environ, suppress_health_check=list(HealthCheck))
analyzer = PythonAnalyzer()
CONFIG = None


def run(code: str):
    from cbomscan.config import Config

    assets, _ = analyzer.analyze(code.encode("utf-8", "surrogatepass"), "x.py")
    return [evaluate(a, Config()) for a in assets]


# ── Robustesse : aucune entrée ne doit faire planter l'analyseur ─────────────
@SETTINGS
@given(st.text())
def test_arbitrary_text_never_crashes(code):
    for finding in run(code):
        assert finding.asset.line >= 1


@SETTINGS
@given(st.binary())
def test_arbitrary_bytes_never_crash(data):
    analyzer.analyze(data, "x.py")


@SETTINGS
@given(st.sampled_from(CORPUS), st.data())
def test_corrupted_real_code_never_crashes(path, data):
    """Code réaliste, tronqué, dupliqué ou saboté à un endroit aléatoire."""
    source = path.read_text()
    start = data.draw(st.integers(0, len(source)))
    end = data.draw(st.integers(start, min(len(source), start + 200)))
    noise = data.draw(st.text(alphabet="()[]{}\"'\\\n :=,.#@", max_size=8))
    mutated = source[:start] + noise + source[end:]
    lines = mutated.count("\n") + 1
    for finding in run(mutated):
        assert 1 <= finding.asset.line <= lines


@SETTINGS
@given(st.integers(1, 400))
def test_deep_nesting_is_handled(depth):
    run("x = " + "(" * depth + "1" + ")" * depth + "\n")
    run("f(" * depth + ")" * depth + "\n")
    run("[" * depth + "]" * depth + "\n")


# ── Invariants de jugement ───────────────────────────────────────────────────
SNIPPETS = [spellings(m, mem, a)["membre importé"] for m, mem, a, _ in CASES]


@SETTINGS
@given(st.lists(st.sampled_from(SNIPPETS), min_size=1, max_size=6))
def test_scores_stay_in_range_and_are_monotonic(chosen):
    findings = run("\n".join(chosen))
    scores = compute(findings)
    for value in (scores.hygiene, scores.pqc):
        assert value is None or 0 <= value <= 100
    # Ajouter du code ne peut jamais améliorer le score d'hygiène.
    more = run("\n".join(chosen) + "\nimport hashlib\nhashlib.md5(b'x')\n")
    before, after = scores.hygiene, hygiene_score(more)
    assert before is None or after <= before


@SETTINGS
@given(st.lists(st.sampled_from(SNIPPETS), min_size=1, max_size=5), st.integers(0, 30))
def test_fingerprints_ignore_line_numbers(chosen, shift):
    code = "\n".join(chosen) + "\n"
    original = sorted(baseline.fingerprint(f) for f in run(code))
    shifted = sorted(baseline.fingerprint(f) for f in run("\n" * shift + code))
    assert original == shifted


@SETTINGS
@given(st.sampled_from(SNIPPETS))
def test_unresolved_findings_are_never_ok(code):
    for finding in run(code):
        if "unresolved" in finding.asset.flags or finding.asset.algorithm == "unknown":
            assert finding.severity not in {Severity.OK, Severity.INFO}


@SETTINGS
@given(st.lists(st.sampled_from(SNIPPETS), min_size=1, max_size=5))
def test_baseline_of_a_scan_makes_the_same_scan_pass(chosen):
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "a.py").write_text("\n".join(chosen))
        first = scan(Path(directory))
        known = baseline.Counter(baseline.build(first.findings)["fingerprints"])
        second = scan(Path(directory), baseline=known)
        assert second.gate.passed and not second.violations


# ── Sorties : jamais de contenu actif ────────────────────────────────────────
@SETTINGS
@given(st.text())
def test_markdown_escape_leaves_no_active_characters(value):
    escaped = markdown.escape(value)
    assert "<" not in escaped and ">" not in escaped
    assert "@" not in escaped.replace("@\u2060", "")
    assert "\x1b" not in escaped


@SETTINGS
@given(st.text())
def test_clean_removes_control_characters(value):
    cleaned = clean(value)
    assert not any((ord(c) < 32 and c != "\ufffd") or 0x7F <= ord(c) <= 0x9F for c in cleaned)


# ── Entrées externes ─────────────────────────────────────────────────────────
@SETTINGS
@given(st.text(max_size=60))
def test_parse_target_only_raises_value_error(value):
    try:
        host, port = tls.parse_target(value)
    except ValueError:
        return
    assert 0 < port < 65536 and host and not host.startswith("-")


@SETTINGS
@given(st.one_of(st.none(), st.integers(), st.text(max_size=20), st.lists(st.integers()),
                 st.dictionaries(st.text(max_size=12), st.one_of(
                     st.none(), st.integers(-5, 300), st.booleans(), st.text(max_size=8),
                     st.lists(st.text(max_size=6), max_size=3), st.dictionaries(
                         st.text(max_size=12), st.integers(-5, 300), max_size=3)), max_size=6)))
def test_config_loader_only_raises_config_error(value):
    import yaml

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / ".cbomscan.yml"
        path.write_text(yaml.safe_dump(value))
        with contextlib.suppress(ConfigError):
            load_config(path)


@pytest.fixture(scope="module")
def sandbox(tmp_path_factory):
    root = tmp_path_factory.mktemp("racine")
    (root / "dossier").mkdir()
    (root.parent / "dehors").mkdir(exist_ok=True)
    (root / "lien").symlink_to(root.parent / "dehors", target_is_directory=True)
    return root.resolve()


@SETTINGS
@given(st.lists(st.sampled_from(["..", ".", "dossier", "lien", "", "a", "...", "%2e%2e", "\\"]),
                max_size=7))
def test_resolve_inside_never_escapes(sandbox, parts):
    try:
        result = resolve_inside(sandbox, "/".join(parts))
    except RequestError:
        return
    assert result == sandbox or sandbox in result.parents


@SETTINGS
@given(st.text(alphabet=string.printable + "é\x00", max_size=40))
def test_resolve_inside_rejects_hostile_strings(sandbox, value):
    try:
        result = resolve_inside(sandbox, value)
    except RequestError:
        return
    assert result == sandbox or sandbox in result.parents
