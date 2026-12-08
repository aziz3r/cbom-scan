"""Détection dans le code Python : vrais positifs, pièges et résolution."""

import pytest


def found(findings):
    return [(f.asset.display_name, f.rule_id) for f in findings]


def only(findings):
    assert len(findings) == 1, found(findings)
    return findings[0]


@pytest.mark.parametrize("code, algorithm, rule", [
    ("import hashlib\nhashlib.md5(b'x')", "MD5", "CR001"),
    ("import hashlib\nhashlib.sha1(b'x')", "SHA-1", "CR002"),
    ("import hashlib\nhashlib.new('md5', b'x')", "MD5", "CR001"),
    ("import hashlib as h\nh.md5(b'x')", "MD5", "CR001"),
    ("from hashlib import md5 as digest\ndigest(b'x')", "MD5", "CR001"),
    ("import hashlib\nbuilder = hashlib.md5\nbuilder(b'x')", "MD5", "CR001"),
    ("try:\n    from Cryptodome.Cipher import DES\nexcept ImportError:\n    from Crypto.Cipher import DES\n"
     "DES.new(k, DES.MODE_CBC)", "DES-CBC", "CR003"),
    ("from Crypto.Cipher import AES\nAES.new(key, AES.MODE_ECB)", "AES-ECB", "CR004"),
    ("from Crypto.Cipher import ARC4\nARC4.new(key)", "RC4", "CR003"),
    ("from Crypto.Hash import MD5\nMD5.new(data)", "MD5", "CR001"),
    ("from Crypto.PublicKey import RSA\nRSA.generate(1024)", "RSA-1024", "CR005"),
    ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
     "rsa.generate_private_key(65537, 1024)", "RSA-1024", "CR005"),
    ("from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as gen\n"
     "gen(public_exponent=65537, key_size=512)", "RSA-512", "CR005"),
    ("from cryptography.hazmat.primitives.asymmetric import dsa\ndsa.generate_private_key(1024)",
     "DSA-1024", "CR005"),
    ("from cryptography.hazmat.primitives.asymmetric import ec\n"
     "ec.generate_private_key(ec.SECP192R1())", "EC P-192", "CR006"),
    ("from cryptography.hazmat.primitives import hashes\nhashes.Hash(hashes.MD5())", "MD5", "CR001"),
    ("import ssl\nssl.SSLContext(ssl.PROTOCOL_TLSv1)", "TLSv1.0", "CR007"),
    ("import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_1", "TLSv1.1", "CR007"),
    ("import ssl\nssl._create_unverified_context()", "TLS-unverified", "CR008"),
    ("import ssl\nctx.verify_mode = ssl.CERT_NONE", "TLS-unverified", "CR008"),
    ("import ssl\nctx.check_hostname = False", "TLS-unverified", "CR008"),
    ("import requests\nrequests.get(url, verify=False)", "TLS-unverified", "CR008"),
    ("import httpx\nhttpx.Client(verify=False)", "TLS-unverified", "CR008"),
    ("import requests\ns = requests.Session()\ns.post(url, verify=False)", "TLS-unverified", "CR008"),
    ("import jwt\njwt.decode(t, options={'verify_signature': False})", "JWT-unverified", "CR009"),
    ("from jose import jwt\njwt.encode(p, k, algorithm='none')", "JWT-none", "CR009"),
    ("import jwt\njwt.encode(p, k, algorithm='ES256')", "ECDSA P-256", "PQ002"),
    ("import jwt\njwt.encode(p, k, 'HS256')", "HMAC-SHA-256", "OK001"),
    ("import random\ndef make_token():\n    return random.randint(0, 999999)", "insecure-random", "CR012"),
    ("import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)", "HMAC-SHA-1", "RV001"),
    ("import hmac, hashlib\nhmac.new(k, m, digestmod='sha256')", "HMAC-SHA-256", "OK001"),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', pw, salt, 1000)", "PBKDF2", "CR011"),
    ("import hashlib\nhashlib.pbkdf2_hmac('sha256', pw, salt, 600_000)", "PBKDF2", "OK001"),
    ("from Crypto.Protocol.KDF import PBKDF2\nPBKDF2(pw, salt)", "PBKDF2", "CR011"),
])
def test_detection(analyze, code, algorithm, rule):
    assert found([only(analyze(code))]) == [(algorithm, rule)]


@pytest.mark.parametrize("code", [
    "# hashlib.md5(b'x')\n",
    "message = 'ne jamais utiliser hashlib.md5() ni RSA-1024'\n",
    '"""\nExemple : hashlib.md5(data)\n"""\n',
    "def md5(x):\n    return x\nmd5(b'x')\n",
    "from monprojet.outils import hashlib\nhashlib.md5(b'x')\n",
    "from .crypto import md5\nmd5(b'x')\n",
    "import hashlib\ndef f(hashlib):\n    return hashlib.md5(b'x')\n",
    "class hashlib:\n    pass\nhashlib.md5()\n",
    "import random\ndef lancer_de():\n    return random.randint(1, 6)\n",
    "import secrets\ntoken = secrets.token_hex()\n",
    "requests = FakeClient()\nrequests.get(url, verify=False)\n",
    "import ssl\nctx.options |= ssl.OP_NO_TLSv1\n",
    "des = 'description'\nrc4_count = 3\n",
])
def test_no_false_positive(analyze, code):
    assert found(analyze(code)) == []


def test_constant_propagation(analyze):
    code = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "BASE = 512\nSIZE = BASE * 2\n"
            "def f():\n    return rsa.generate_private_key(65537, key_size=SIZE)\n")
    assert found(analyze(code)) == [("RSA-1024", "CR005")]


@pytest.mark.parametrize("code", [
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "def f(size):\n    return rsa.generate_private_key(65537, size)\n",
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "SIZE = 1024\nSIZE = 4096\nrsa.generate_private_key(65537, SIZE)\n",
    "import hashlib\nhashlib.new(name)\n",
    # Trouvé sur PyCryptodome : un HMAC au hachage inconnu était « conforme ».
    "from Crypto.Hash import HMAC\ndef f(mod):\n    HMAC.new(key, digestmod=mod)\n",
    "import hmac\ndef f(mod):\n    hmac.new(key, msg, mod)\n",
    "import jwt\njwt.encode(p, k, algorithm=settings.ALG)\n",
])
def test_unresolved_is_never_declared_safe(analyze, code):
    finding = only(analyze(code))
    assert finding.severity.value in {"review", "quantum"}
    assert finding.classical.value == "unknown"


def test_password_context(analyze):
    code = "import hashlib\ndef store(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n"
    finding = only(analyze(code))
    assert (finding.rule_id, finding.severity.value) == ("CR010", "high")


def test_password_through_update(analyze):
    code = "import hashlib\ndef f(user_password):\n    h = hashlib.md5()\n    h.update(user_password)\n"
    assert only(analyze(code)).rule_id == "CR010"


def test_non_security_hash_does_not_block(analyze):
    finding = only(analyze("import hashlib\nhashlib.md5(b'x', usedforsecurity=False)"))
    assert (finding.rule_id, finding.blocking) == ("IN001", False)


def test_cipher_is_reported_once_with_mode_and_size(analyze):
    code = ("import os\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "key = os.urandom(32)\nalgorithm = algorithms.AES(key)\nmode = modes.ECB()\n"
            "Cipher(algorithm, mode)\n")
    assert found(analyze(code)) == [("AES-256-ECB", "CR004")]


def test_aes_unknown_size_needs_review(analyze):
    code = "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\ndef f(k):\n    return AESGCM(k)\n"
    assert only(analyze(code)).rule_id == "RV005"


def test_cbc_needs_review(analyze):
    code = "from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\nAES.new(get_random_bytes(32), AES.MODE_CBC)"
    assert found(analyze(code)) == [("AES-256-CBC", "RV002")]


def test_sha1_in_oaep_is_not_critical(analyze):
    code = ("from cryptography.hazmat.primitives import hashes\n"
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)\n")
    assert {f.rule_id for f in analyze(code)} == {"RV006"}


def test_hybrid_requires_both_components(analyze):
    header = "from cryptography.hazmat.primitives.asymmetric import x25519, mlkem\n"
    hybrid = header + ("def f():\n    a = x25519.X25519PrivateKey.generate()\n"
                       "    b = mlkem.MLKEM768PrivateKey.generate()\n")
    alone = header + "def f():\n    a = x25519.X25519PrivateKey.generate()\n"
    separate = header + ("def f():\n    a = x25519.X25519PrivateKey.generate()\n"
                         "def g():\n    b = mlkem.MLKEM768PrivateKey.generate()\n")
    assert {f.quantum.value for f in analyze(hybrid)} == {"hybrid", "resistant"}
    assert only(analyze(alone)).quantum.value == "vulnerable"
    assert "vulnerable" in {f.quantum.value for f in analyze(separate)}


def test_syntax_error_still_analyzes_what_it_can():
    from cbomscan.analyzers.python_analyzer import PythonAnalyzer

    assets, has_error = PythonAnalyzer().analyze(b"import hashlib\nhashlib.md5(b'')\ndef (:\n", "x.py")
    assert has_error and [a.algorithm for a in assets] == ["MD5"]


def test_deeply_nested_input_does_not_crash(analyze):
    analyze("x = " + "[" * 3000 + "]" * 3000)


# ── Contexte : erreurs de jugement relevées sur du code réel ─────────────────
@pytest.mark.parametrize("code, rule", [
    # PyCryptodome : étapes internes de bcrypt/PBKDF2, pas un stockage de mot de passe
    ("from Crypto.Hash import SHA512\ndef _bcrypt_pbkdf(password, salt):\n    return SHA512.new(password).digest()\n", "OK001"),
    ("from Crypto.Hash import SHA256\ndef _pbkdf2_hmac_assist(password):\n    return SHA256.new(password).digest()\n", "OK001"),
    # Paramiko : on lit seulement la taille du condensat
    ("from hashlib import sha1\nsalt = os.urandom(sha1().digest_size)\n", "IN001"),
    ("import hashlib\nsize = hashlib.md5().block_size\n", "IN001"),
    # Paramiko : empreinte d'identification d'une clé
    ("from hashlib import md5\ndef get_fingerprint(self):\n    return md5(self.asbytes()).digest()\n", "RV007"),
    # Vrai problème : doit rester bloquant
    ("import hashlib\ndef store(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n", "CR010"),
    ("import hashlib\ndef f(data):\n    return hashlib.md5(data).digest()\n", "CR001"),
])
def test_context_aware_judgement(analyze, code, rule):
    finding = only(analyze(code))
    assert finding.rule_id == rule
    assert finding.blocking is (rule in {"CR010", "CR001"})


def test_truncated_sha512_has_its_real_name(analyze):
    code = 'from Crypto.Hash import SHA512\nSHA512.new(truncate="256")\nSHA512.new(truncate="224")\nSHA512.new()\n'
    assert [f.asset.algorithm for f in analyze(code)] == ["SHA-512/256", "SHA-512/224", "SHA-512"]


def test_sha1_hashing_data_in_a_kdf_is_still_reported(analyze):
    code = "import hashlib\ndef derive_key(data):\n    return hashlib.sha1(data).digest()\n"
    finding = only(analyze(code))
    assert (finding.rule_id, finding.asset.usage, finding.blocking) == ("CR002", "kdf", True)


@pytest.mark.parametrize("code", [
    "import ssl\nif v == ssl.TLSVersion.TLSv1:\n    pass\n",
    "import ssl\nif v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):\n    pass\n",
    "import ssl\nlegacy = v not in [ssl.PROTOCOL_TLSv1]\n",
    "from ssl import PROTOCOL_TLSv1\nif v in {PROTOCOL_TLSv1}:\n    pass\n",
])
def test_comparing_a_legacy_version_is_not_enabling_it(analyze, code):
    """Trouvé en analysant le propre code de l'outil."""
    assert analyze(code) == []
