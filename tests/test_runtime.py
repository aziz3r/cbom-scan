"""Analyse dynamique : de vrais programmes Python, Node et Java sont exécutés et observés."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cbomscan.models import Asset
from cbomscan.runtime import merge, trace
from cbomscan.scanner import scan

PYTHON = """import hashlib, hmac, os, ssl
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
NAME = os.environ.get("ALGO", "md5")
hashlib.new(NAME, b"SECRET-DATA")
getattr(hashlib, "sha" + "1")(b"x")
hashlib.pbkdf2_hmac("sha256", b"SECRET-PASSWORD", b"salt", 1000)
hmac.new(b"SECRET-KEY", b"m", hashlib.sha256)
rsa.generate_private_key(65537, int("1024"))
ec.generate_private_key(ec.SECP256R1())
Cipher(algorithms.AES(os.urandom(32)), modes.ECB()).encryptor()
"""
NODE = """const crypto = require("node:crypto");
const name = process.env.ALGO || "md5";
crypto.createHash(name).update("SECRET-DATA").digest();
crypto["create" + "Hmac"]("sha1", "SECRET-KEY").update("m").digest();
crypto.createCipheriv("aes-256-gcm", Buffer.alloc(32), Buffer.alloc(12));
crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
crypto.pbkdf2Sync("SECRET-PASSWORD", "s", 1000, 16, "sha256");
"""
JAVA = """import java.security.*;
import javax.crypto.*;
public class Main {
    public static void main(String[] args) throws Exception {
        String name = args.length > 0 ? args[0] : "MD5";
        MessageDigest.getInstance(name);
        Cipher.getInstance("DES/ECB/PKCS5Padding");
        Mac.getInstance("HmacSHA1");
    }
}
"""


def observe(tmp_path: Path, command: list[str]):
    output = tmp_path / "runtime.json"
    assert trace.run(command, tmp_path.resolve(), output) == 0
    return output, merge.load(output)


def places(events):
    return {(e["line"], merge.to_asset(e).display_name) for e in events if merge.to_asset(e)}


def test_python_program_is_observed_without_recording_any_data(tmp_path):
    (tmp_path / "app.py").write_text(PYTHON)
    output, events = observe(tmp_path, [sys.executable, str(tmp_path / "app.py")])
    assert {(5, "MD5"), (6, "SHA-1"), (7, "PBKDF2"), (8, "HMAC-SHA-256"), (9, "RSA-1024"), (10, "EC P-256"),
            (11, "AES-256-ECB")} <= places(events)
    assert "SECRET" not in output.read_text()


@pytest.mark.skipif(shutil.which("node") is None, reason="Node absent")
def test_node_commonjs_and_es_modules(tmp_path):
    (tmp_path / "app.js").write_text(NODE)
    output, events = observe(tmp_path, ["node", str(tmp_path / "app.js")])
    assert {(3, "MD5"), (4, "HMAC-SHA-1"), (5, "AES-256-GCM"), (6, "RSA-1024"), (7, "PBKDF2")} <= places(events)
    assert "SECRET" not in output.read_text()
    (tmp_path / "m.mjs").write_text('import { createHash } from "node:crypto";\ncreateHash("sha1");\n')
    assert (2, "SHA-1") in places(observe(tmp_path, ["node", str(tmp_path / "m.mjs")])[1])


@pytest.mark.skipif(shutil.which("javac") is None or trace.jfr_binary() is None
                    or (trace.java_major_version() or 0) < trace.MINIMUM_JAVA, reason="JDK 21 ou plus requis")
def test_java_program_through_flight_recorder(tmp_path):
    (tmp_path / "Main.java").write_text(JAVA)
    subprocess.run(["javac", "-d", str(tmp_path / "classes"), str(tmp_path / "Main.java")], check=True)
    _, events = observe(tmp_path, ["java", "-cp", str(tmp_path / "classes"), "Main"])
    # Flight Recorder seul ne donne que « DES » ; avec l'agent (Java 24+), le mode est connu.
    cipher = "DES-ECB" if (trace.java_major_version() or 0) >= trace.AGENT_JAVA else "DES"
    assert {(6, "MD5"), (7, cipher), (8, "HMAC-SHA-1")} <= places(events)


@pytest.mark.skipif(shutil.which("javac") is None or (trace.java_major_version() or 0) < trace.AGENT_JAVA,
                    reason="JDK 24 ou plus requis pour l'agent")
def test_java_agent_gives_mode_and_key_size(tmp_path):
    """Valeurs venant de l'extérieur : seul le programme en marche les connaît."""
    (tmp_path / "Main.java").write_text(
        'import java.security.*;\nimport javax.crypto.*;\npublic class Main {\n'
        '  public static void main(String[] a) throws Exception {\n'
        '    Cipher.getInstance(a.length > 0 ? a[0] : "DES/ECB/PKCS5Padding");\n'
        '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n    g.initialize(Integer.parseInt("1024"));\n'
        '    KeyGenerator k = KeyGenerator.getInstance("AES");\n    k.init(Integer.parseInt("128"));\n  }\n}\n')
    subprocess.run(["javac", "-d", str(tmp_path / "classes"), str(tmp_path / "Main.java")], check=True)
    _, events = observe(tmp_path, ["java", "-cp", str(tmp_path / "classes"), "Main"])
    assert {(5, "DES-ECB"), (7, "RSA-1024"), (9, "AES-128")} <= places(events)
    assert not any(e["line"] == 5 and e["algorithm"] == "DES" for e in events)  # pas de doublon sans mode


def test_tracing_does_not_change_program_behaviour(tmp_path):
    code = ("import hashlib, sys\ntry:\n    hashlib.new('inexistant')\nexcept ValueError:\n    sys.exit(7)\n")
    (tmp_path / "e.py").write_text(code)
    assert trace.run([sys.executable, str(tmp_path / "e.py")], tmp_path.resolve(), tmp_path / "r.json") == 7


def test_runtime_findings_complete_the_static_analysis(tmp_path):
    project = tmp_path / "p"
    project.mkdir()
    (project / "app.py").write_text(PYTHON)
    output = tmp_path / "runtime.json"
    trace.run([sys.executable, str(project / "app.py")], project.resolve(), output)
    observed = [a for a in map(merge.to_asset, merge.load(output)) if a]
    static, both = scan(project), scan(project, runtime=observed)
    assert "MD5" not in {f.asset.algorithm for f in static.findings}
    found = {(f.asset.line, f.asset.display_name, f.asset.source) for f in both.findings}
    assert {(5, "MD5", "runtime"), (6, "SHA-1", "runtime"), (9, "RSA-1024", "runtime")} <= found
    assert not any(f.asset.algorithm == "unknown" for f in both.findings)  # inconnues levées
    assert not any(f.asset.line == 8 and f.asset.algorithm == "SHA-256" for f in both.findings)
    assert both.runtime["confirmed"] >= 3 and both.runtime["resolved"] >= 2


def test_invalid_runtime_file_is_an_error(tmp_path):
    from typer.testing import CliRunner

    from cbomscan.cli import app

    (tmp_path / "r.json").write_text("{}")
    assert CliRunner().invoke(app, [str(tmp_path), "--runtime", str(tmp_path / "r.json"), "--no-cbom"]).exit_code == 2


@pytest.mark.parametrize("event, expected", [
    ({"algorithm": "JWT", "jwt_algorithm": "none"}, "JWT-none"),
    ({"algorithm": "JWT", "jwt_algorithm": "ES384"}, "ECDSA P-384"),
    ({"algorithm": "cipher", "cipher": "des-ede3-cbc"}, "3DES-CBC"),
    ({"algorithm": "TLSv1", "api": "TLS"}, "TLSv1.0"),
    ({"algorithm": "AES/GCM/NoPadding", "service": "Cipher"}, "AES-GCM"),
    ({"algorithm": "SHA256withRSA", "service": "Signature"}, "RSA"),
    ({"algorithm": "quelque-chose"}, "unknown"),
])
def test_event_translation(event, expected):
    asset = merge.to_asset({"path": "a", "line": 1, "api": "x", **event})
    assert asset is not None and asset.display_name == expected


def test_trace_requires_a_command():
    with pytest.raises(SystemExit):
        trace.main(["--"])


def test_unmatched_events_are_deduplicated():
    event = Asset("MD5", "a.py", 3, source="runtime")
    only, summary = merge.merge([], [event, Asset("MD5", "a.py", 3, source="runtime")])
    assert len(only) == 1 and summary["only_runtime"] == 1
