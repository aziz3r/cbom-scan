"""L'analyse parallèle doit donner exactement le même résultat que la séquentielle."""

import pytest

from cbomscan import parallel
from cbomscan.scanner import ScanError, scan


def build(root, count):
    for index in range(count):
        body = "import hashlib\nhashlib.md5(b'')\n" if index % 7 == 0 else "x = 1\n"
        (root / f"m{index:03}.py").write_text(body)
    (root / "config.py").write_text("ALGO = 'sha1'\n")
    (root / "use.py").write_text("import hashlib\nfrom config import ALGO\nhashlib.new(ALGO)\n")
    (root / "w.js").write_text("require('crypto').createHash('md5');\n")


def summary(result):
    return [(f.asset.path, f.asset.line, f.asset.display_name, f.rule_id, f.fingerprint) for f in result.findings]


def test_same_result_in_parallel(tmp_path, monkeypatch):
    monkeypatch.setattr(parallel, "THRESHOLD", 10)
    build(tmp_path, 60)
    sequential, concurrent = scan(tmp_path, jobs=1), scan(tmp_path, jobs=4)
    assert summary(sequential) == summary(concurrent)
    assert ("use.py", 3, "SHA-1", "CR002") in [s[:4] for s in summary(concurrent)]


def test_a_failing_worker_fails_the_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(parallel, "analyse", lambda tasks, *a: {tasks[0][0]: "ValueError: bug"})
    (tmp_path / "a.py").write_text("x = 1\n")
    with pytest.raises(ScanError, match="échec d'analyse"):
        scan(tmp_path)


def test_small_projects_stay_sequential(tmp_path):
    assert parallel.analyse([("a.py", "Python")], {}, 1000, 8) == {}


def test_jobs_from_the_environment(monkeypatch):
    monkeypatch.setenv("CBOM_JOBS", "3")
    assert parallel.default_jobs() == 3
    monkeypatch.setenv("CBOM_JOBS", "n'importe quoi")
    assert 1 <= parallel.default_jobs() <= parallel.MAX_WORKERS


def test_falls_back_when_processes_cannot_start(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError("interdit")

    monkeypatch.setattr(parallel, "ProcessPoolExecutor", refuse)
    monkeypatch.setattr(parallel, "THRESHOLD", 1)
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    assert len(scan(tmp_path, jobs=4).findings) == 1
