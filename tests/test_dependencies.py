"""Inventaire des bibliothèques cryptographiques déclarées par un projet."""

import json

import pytest

from cbomscan.dependencies import parse
from cbomscan.reporters import cbom
from cbomscan.scanner import scan


def names(path, content):
    return [(d.name, d.status, d.version) for d in parse(path, content)]


def test_requirements():
    text = "# c\n-r autre.txt\ncryptography==50.0.2\nPyNaCl>=1\nflask\nPyJWT[crypto]==2.9.0 ; python_version>'3'\n"
    assert names("requirements-dev.txt", text) == [
        ("cryptography", "analysed", "50.0.2"), ("pynacl", "unsupported", None), ("pyjwt", "analysed", "2.9.0")]


def test_pyproject_pipfile_and_poetry():
    text = ('[project]\ndependencies = ["pycryptodome==3.1.0"]\n[project.optional-dependencies]\nx = ["passlib"]\n'
            '[tool.poetry.dependencies]\necdsa = "^0.19"\n')
    assert [n for n, _, _ in names("pyproject.toml", text)] == ["pycryptodome", "passlib", "ecdsa"]
    assert [n for n, _, _ in names("Pipfile", '[packages]\nbcrypt = "*"\n')] == ["bcrypt"]


def test_package_json():
    text = json.dumps({"dependencies": {"jsonwebtoken": "9.0.2", "left-pad": "1"},
                       "devDependencies": {"node-forge": "^1.3.0", "@noble/curves": "1.0.0"}})
    assert names("web/package.json", text) == [
        ("jsonwebtoken", "analysed", "9.0.2"), ("node-forge", "unsupported", None),
        ("@noble/curves", "unsupported", "1.0.0")]


def test_maven_and_gradle():
    pom = ('<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies><dependency><groupId>io.jsonwebtoken'
           '</groupId><artifactId>jjwt-api</artifactId><version>${v}</version></dependency></dependencies></project>')
    assert names("pom.xml", pom) == [("io.jsonwebtoken:jjwt-api", "unsupported", None)]
    gradle = "implementation 'commons-codec:commons-codec:1.17.1'\napi(\"com.auth0:java-jwt:4.4.0\")\n"
    assert [n for n, _, _ in names("build.gradle", gradle)] == ["commons-codec:commons-codec", "com.auth0:java-jwt"]


@pytest.mark.parametrize("path, content", [
    ("package.json", "{pas du json"), ("pom.xml", "<project>"), ("pyproject.toml", "[["),
    ("pom.xml", '<!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><project>&b;</project>'),
])
def test_malformed_or_hostile_manifests_are_reported_not_trusted(path, content):
    assert parse(path, content) is None


def test_unsupported_dependency_is_a_blind_spot_and_reaches_the_cbom(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography==50.0.2\njwcrypto==1.5\n")
    (tmp_path / "a.py").write_text("x = 1\n")
    result = scan(tmp_path)
    assert result.verdict == "partial"
    assert [s.reason for s in result.coverage.blind_spots] == ["dépendance cryptographique non analysée : jwcrypto"]
    document = json.loads(cbom.render(result))
    libraries = {c["name"]: c for c in document["components"] if c["type"] == "library"}
    assert libraries["cryptography"]["purl"] == "pkg:pypi/cryptography@50.0.2"
    assert set(libraries) == {"cryptography", "jwcrypto"}


def test_import_and_declaration_are_not_counted_twice(tmp_path):
    (tmp_path / "requirements.txt").write_text("passlib\n")
    (tmp_path / "a.py").write_text("import passlib\n")
    assert len(scan(tmp_path).coverage.blind_spots) == 1
