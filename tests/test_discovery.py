"""Aucun code ne doit échapper à l'analyse à cause de son emplacement ou de son format."""

import json
import os
import subprocess

import pytest

from cbomscan.scanner import scan

MD5 = "import hashlib\nhashlib.md5(b'x')\n"


def tree(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return root


def git(root, *arguments):
    environment = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *arguments],
                   cwd=root, env=environment, check=True, capture_output=True)


def paths(result):
    return sorted({f.asset.path for f in result.findings})


@pytest.mark.parametrize("folder", ["build", "dist", "out", "target", "src/build", "coverage"])
def test_source_in_a_folder_named_like_output_is_read(tmp_path, folder):
    """Régression : `src/build/` n'était jamais lu et le projet pouvait être « validé »."""
    result = scan(tree(tmp_path, {f"{folder}/x.py": MD5}))
    assert paths(result) == [f"{folder}/x.py"] and result.verdict == "blocked"


def test_ignored_build_output_is_skipped_but_listed(tmp_path):
    tree(tmp_path, {".gitignore": "build/\n", "build/x.py": MD5, "a.py": "x = 1\n"})
    git(tmp_path, "init", "-q")
    result = scan(tmp_path)
    assert result.findings == [] and any("build/" in s for s in result.coverage.skipped)
    assert result.verdict == "passed"


def test_new_uncommitted_source_in_build_is_read(tmp_path):
    tree(tmp_path, {"a.py": "x = 1\n"})
    git(tmp_path, "init", "-q")
    tree(tmp_path, {"build/x.py": MD5})
    assert paths(scan(tmp_path)) == ["build/x.py"]


@pytest.mark.parametrize("folder", ["node_modules/pkg", "venv/lib", ".venv/lib"])
def test_dependencies_are_skipped_unless_committed(tmp_path, folder):
    tree(tmp_path, {f"{folder}/x.py": MD5})
    git(tmp_path, "init", "-q")
    assert scan(tmp_path).findings == []
    git(tmp_path, "add", "-f", "-A")
    assert paths(scan(tmp_path)) == [f"{folder}/x.py"]


def test_hostile_git_configuration_is_not_executed(tmp_path):
    tree(tmp_path, {"a.py": MD5})
    git(tmp_path, "init", "-q")
    marker = tmp_path.parent / "executed"
    git(tmp_path, "config", "core.fsmonitor", f"touch {marker}")
    scan(tmp_path)
    assert not marker.exists()


def test_internal_links_are_not_a_gap_but_external_ones_are(tmp_path):
    project = tree(tmp_path / "p", {"lib/a.py": MD5})
    (project / "alias").symlink_to(project / "lib", target_is_directory=True)
    result = scan(project)
    assert paths(result) == ["lib/a.py"] and not any("ignoré" in g for g in result.gaps)
    outside = tree(tmp_path / "dehors", {"s.py": MD5})
    (project / "externe.py").symlink_to(outside / "s.py")
    assert any("ignoré" in g for g in scan(project).gaps)


def test_minified_code_is_read(tmp_path):
    result = scan(tree(tmp_path, {"app.min.js": "const c=require('crypto');c.createHash('md5');"}))
    assert paths(result) == ["app.min.js"]


def test_notebooks_components_and_scripts_without_extension(tmp_path):
    notebook = {"cells": [{"cell_type": "markdown", "source": ["hashlib.sha1"]},
                          {"cell_type": "code", "source": ["%pip install x\n", "import hashlib\n"]},
                          {"cell_type": "code", "source": "import hashlib\nhashlib.md5(b'')\n"}]}
    tree(tmp_path, {
        "n.ipynb": json.dumps(notebook),
        "C.vue": "<template><p/></template>\n<script setup lang=\"ts\">\nimport { createHash } from 'crypto';\n"
                 "const x: string = 'a'; createHash('sha1');\n</script>\n",
        "outil": "#!/usr/bin/env python3\n" + MD5,
        "serveur": "#!/usr/bin/env node\nrequire('crypto').createHash('md5');\n",
    })
    result = scan(tmp_path)
    found = {(f.asset.path, f.asset.line, f.asset.algorithm) for f in result.findings}
    assert ("C.vue", 4, "SHA-1") in found
    assert {"n.ipynb", "outil", "serveur"} <= {path for path, _, _ in found}
    assert any(f.asset.symbol.startswith("cellule 3") for f in result.findings)


def test_private_keys_written_in_source_or_config_are_found_without_leaking(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from cbomscan.reporters import cbom, html
    from cbomscan.reporters.common import result_dict

    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    tree(tmp_path, {"settings.py": f'KEY = """{pem}"""\n', "app.yaml": "key: |\n" + pem,
                    "k.js": "const k = " + json.dumps(pem) + ";\n", "doc.md": "-----BEGIN PRIVATE KEY-----\n…\n"})
    result = scan(tmp_path)
    assert paths(result) == ["app.yaml", "k.js", "settings.py"]
    assert {f.rule_id for f in result.findings} == {"CR016"}
    body = pem.splitlines()[1:-1]
    outputs = [cbom.render(result), json.dumps(result_dict(result)), html.render([html.scenario("x", result, "c")])]
    assert not any(line in output for line in body for output in outputs)


@pytest.mark.parametrize("name, content, expected", [
    ("nginx.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers HIGH:RC4:!3DES;\n",
     {"TLSv1.0", "TLSv1.1", "RC4"}),
    ("ssl.conf", "SSLProtocol all -SSLv3 -TLSv1 +TLSv1.1\n", {"TLSv1.1"}),
    (".env", "NODE_TLS_REJECT_UNAUTHORIZED=0\n", {"TLS-unverified"}),
    ("compose.yml", "  - PYTHONHTTPSVERIFY=0\n", {"TLS-unverified"}),
    ("ok.conf", "# ssl_protocols SSLv3;\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers HIGH:!RC4:!DES;\n", set()),
])
def test_tls_settings_in_configuration_files(tmp_path, name, content, expected):
    assert {f.asset.algorithm for f in scan(tree(tmp_path, {name: content})).findings} == expected


def test_a_file_full_of_keys_gives_a_few_findings_with_the_total(tmp_path):
    """PyCryptodome : des fichiers de vecteurs contiennent des milliers de clés."""
    key = "-----BEGIN PRIVATE KEY-----\n" + "A" * 64 + "\n-----END PRIVATE KEY-----\n"
    (tmp_path / "vectors.json").write_text(key * 400)
    findings = scan(tmp_path).findings
    assert len(findings) == 5 and any("400 au total" in f.asset.symbol for f in findings)
    assert sorted(f.asset.line for f in findings) == [1, 4, 7, 10, 13]
