"""Shell, SQL, clés en dur, nonces répétés, services de clés et programmes compilés."""

import shlex
import sys
import time

import pytest

from cbomscan.analyzers import binary, cloud, hardcoded
from cbomscan.analyzers.shell_analyzer import ShellAnalyzer
from cbomscan.analyzers.sql_analyzer import SqlAnalyzer
from cbomscan.config import Config
from cbomscan.policy import evaluate
from cbomscan.runtime import execute
from cbomscan.scanner import scan


def judged(assets):
    return sorted((a.display_name, evaluate(a, Config()).rule_id) for a in assets)


def names(analyzer, code):
    return sorted(a.display_name for a in analyzer().inspect(code.encode(), "f").assets)


@pytest.mark.parametrize("code, expected", [
    ("openssl dgst -md5 fichier", ["MD5"]),
    ("openssl enc -des-ede3-cbc -in a", ["3DES-CBC"]),
    ("openssl enc -aes-256-gcm -in a", ["AES-256-GCM"]),
    ("openssl genrsa -out k.pem 1024", ["RSA-1024"]),
    ("openssl req -x509 -newkey rsa:2048 -sha1 -nodes", ["RSA-2048", "SHA-1"]),
    ("openssl dgst -sha256 f", ["SHA-256"]),
    ("ssh-keygen -t dsa -b 1024 -f id", ["DSA-1024"]),
    ("curl -sk https://x", ["TLS-unverified"]),
    ("wget --no-check-certificate https://x", ["TLS-unverified"]),
    ("git -c http.sslVerify=false clone x", ["TLS-unverified"]),
    ("openssl s_client -tls1 -connect h:443", ["TLSv1.0"]),
    ("echo ok && md5sum a | sudo /usr/bin/openssl sha1", ["MD5", "SHA-1"]),
    ("RUN curl --insecure https://x", ["TLS-unverified"]),
    ("ALGO=-md4\nopenssl dgst $ALGO f", ["MD4"]),
    ("openssl dgst \\\n  -md5 f", ["MD5"]),
])
def test_shell_commands(code, expected):
    assert names(ShellAnalyzer, code) == expected


@pytest.mark.parametrize("code", [
    "# curl -k https://x\necho 'openssl dgst -md5'", "echo des fichiers md5 rsa", "curl -s https://x -o k",
    "grep -k md5 notes.txt", "openssl dgst $INCONNU f", "echo \"guillemet ouvert",
])
def test_shell_words_alone_are_not_findings(code):
    assert names(ShellAnalyzer, code) == []


def test_a_checksum_command_does_not_block():
    asset = ShellAnalyzer().inspect(b"md5sum paquet.tar", "f").assets[0]
    assert not evaluate(asset, Config()).blocking


@pytest.mark.parametrize("code, expected", [
    ("SELECT MD5(nom) FROM t;", ["MD5"]),
    ("INSERT INTO u VALUES (SHA1(CONCAT(sel, mdp)));", ["SHA-1"]),
    ("SELECT SHA2(x, 256), SHA2(y, 0) FROM t", ["SHA-256", "SHA-256"]),
    ("SELECT digest(corps, 'md5'), hmac(a, b, 'sha1') FROM t", ["HMAC-SHA-1", "MD5"]),
    ("UPDATE u SET p = crypt(p, gen_salt('des'))", ["DES"]),
    ("SELECT HASHBYTES('SHA1', @x)", ["SHA-1"]),
    ("SELECT encrypt(d, k, 'aes-ecb/pad:pkcs') FROM t", ["AES-ECB"]),
    ("SELECT DES_ENCRYPT(x)", ["3DES"]),
])
def test_sql_functions(code, expected):
    assert names(SqlAnalyzer, code) == expected


@pytest.mark.parametrize("code", [
    "-- SELECT MD5(x)\nSELECT 1", "/* MD5(x) */ SELECT 1", "INSERT INTO t VALUES ('MD5(x)')",
    "CREATE TABLE md5 (id int)", "CREATE FUNCTION md5(x text) RETURNS text", "SELECT nom_md5 FROM t",
])
def test_sql_text_and_declarations_are_not_findings(code):
    assert names(SqlAnalyzer, code) == []


def test_sql_password_is_judged_as_a_password_hash():
    assert judged(SqlAnalyzer().inspect(b"SELECT MD5(password) FROM u", "f").assets) == [("MD5", "CR010")]


@pytest.mark.parametrize("analyzer, code", [
    (SqlAnalyzer, "'" * 200_000), (SqlAnalyzer, "md5(" * 5_000), (SqlAnalyzer, "/*" * 100_000),
    (ShellAnalyzer, "a;" * 50_000), (ShellAnalyzer, "\\\n" * 20_000),
])
def test_hostile_scripts_stay_fast(analyzer, code):
    started = time.perf_counter()
    analyzer().inspect(code.encode(), "f")
    assert time.perf_counter() - started < 10


KEYS = """from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import hmac, jwt, os
CLE = b"0123456789abcdef"
Fernet(b"SECRET-VALUE-xxxxxxxxxxxxxxxxxxxxxxxxxxxx=")
AESGCM(CLE)
AESGCM(b"k" * 32)
hmac.new("motdepasse".encode(), b"m", "sha256")
jwt.encode({}, "s3cret", algorithm="HS256")
AESGCM(os.urandom(32))
Fernet(os.environ["CLE"])
hmac.new(cle, b"m", "sha256")
"""


def test_hardcoded_keys_are_found_without_keeping_their_value():
    assets = hardcoded.find(KEYS, "app.py")
    assert [a.line for a in assets] == [5, 6, 7, 8, 9]
    assert {evaluate(a, Config()).rule_id for a in assets} == {"CR019"}
    assert "SECRET" not in repr(assets) and "s3cret" not in repr(assets)
    assert {evaluate(a, Config()).rule_id for a in hardcoded.find(KEYS, "tests/test_app.py")} == {"RV009"}


AWS = """import boto3
kms = boto3.client("kms")
kms.create_key(KeySpec="RSA_2048")
kms.sign(KeyId=k, Message=m, SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_1")
kms.generate_data_key(KeyId=k, KeySpec="AES_128")
"""


def test_aws_key_service_calls():
    assert judged(cloud.find(AWS, "a.py")) == [
        ("AES-128", "IN002"), ("RSA", "PQ002"), ("RSA-2048", "PQ003"), ("SHA-1", "CR002")]


@pytest.mark.parametrize("code, expected", [
    ("from azure.keyvault.keys.crypto import SignatureAlgorithm\nSignatureAlgorithm.rs256", ["RSA"]),
    ("from azure.keyvault.keys import KeyClient\nc.create_rsa_key('n', size=1024)", ["RSA-1024"]),
    ("from google.cloud import kms\nkms.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_SIGN_PKCS1_2048_SHA256",
     ["RSA-2048", "SHA-256"]),
    ("import pkcs11\nsession.generate_keypair(pkcs11.KeyType.RSA, 1024)\npkcs11.Mechanism.SHA1_RSA_PKCS",
     ["RSA-1024", "SHA-1"]),
    ("kms.create_key(KeySpec='RSA_2048')", []),  # aucun fournisseur importé
])
def test_other_key_services(code, expected):
    assert sorted(a.display_name for a in cloud.find(code, "a.py")) == expected


def test_compiled_programs_give_hints_that_never_block(write, tmp_path):
    write("p/prog.so", b"\x7fELF" + b"\0" * 20 + b"\0EVP_md5\0" + binary.CONSTANTS["AES"])
    write("p/photo.bin", b"\x89PNG\0EVP_md5\0")
    result = scan(tmp_path / "p", strict_pqc=True, min_score=100)
    assert sorted((f.asset.algorithm, f.rule_id, f.blocking) for f in result.findings) == [
        ("AES", "GN004", False), ("MD5", "GN004", False)]
    assert result.coverage.unsupported == {"programme compilé": 1} and result.verdict == "partial"


def test_scripts_and_dockerfile_are_read_by_the_scanner(write, tmp_path):
    write("p/deploy.sh", "curl -k https://x\nNODE_TLS_REJECT_UNAUTHORIZED=0\n")
    write("p/Dockerfile", "FROM x\nRUN wget --no-check-certificate https://x\n")
    write("p/schema.sql", "SELECT MD5(x);\n")
    result = scan(tmp_path / "p")
    assert {f.asset.path for f in result.findings} == {"deploy.sh", "Dockerfile", "schema.sql"}
    assert result.coverage.languages == {"Shell": 2, "SQL": 1}


NONCES = """import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
aes = AESGCM(AESGCM.generate_key(128))
assert isinstance(aes, AESGCM)
fixe = b"n" * 12
for message in (b"un", b"un"):
    aes.encrypt(fixe, message, None)
for message in (b"un", b"deux"):
    aes.encrypt(os.urandom(12), message, None)
chacha = ChaCha20Poly1305(b"k" * 32)
chacha.encrypt(fixe, b"un", None)
chacha.decrypt(fixe, chacha.encrypt(fixe, b"un", None), None)
AESGCM(b"a" * 16).encrypt(fixe, b"autre", None)
aes.encrypt(fixe, b"DIFFERENT", None)
"""


def test_only_a_real_nonce_reuse_is_reported(write, tmp_path):
    write("p/app.py", NONCES)
    folder = tmp_path / "p"
    observation = execute.execute(folder, f"{shlex.quote(sys.executable)} app.py", host=True)
    assert observation.exit_code == 0  # le comportement du programme est inchangé
    reused = [e for e in observation.events if e["algorithm"] == "nonce-reuse"]
    assert [e["line"] for e in reused] == [14]  # même clé, même nonce, message différent
    assert "DIFFERENT" not in str(observation.events)
    # Le mouchard calcule lui-même des empreintes : elles ne sont pas des usages du programme.
    assert not any("blake2" in e["api"] for e in observation.events)
