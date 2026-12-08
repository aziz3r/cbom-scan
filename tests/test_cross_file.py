"""Suivi des valeurs d'un fichier à l'autre, dans les trois langages."""

import pytest

from cbomscan.scanner import scan


def run(tmp_path, files):
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return {(f.asset.path, f.asset.line, f.asset.display_name) for f in scan(tmp_path).findings}


def test_python_constants_reexports_and_relative_imports(tmp_path):
    found = run(tmp_path, {
        "app/__init__.py": "",
        "app/config.py": "import hashlib\nALGO = 'md5'\nBITS = 512 * 2\nfrom hashlib import sha1 as legacy\n"
                         "DIGEST = hashlib.md5\n",
        "app/use.py": "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
                      "from .config import ALGO, legacy\nfrom app import config\nfrom app.config import DIGEST\n"
                      "hashlib.new(ALGO)\nrsa.generate_private_key(65537, config.BITS)\nlegacy(b'')\nDIGEST(b'')\n",
    })
    assert found == {("app/use.py", 6, "MD5"), ("app/use.py", 7, "RSA-1024"), ("app/use.py", 8, "SHA-1"),
                     ("app/use.py", 9, "MD5")}


def test_python_values_flow_from_callers_into_functions(tmp_path):
    found = run(tmp_path, {
        "util.py": "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
                   "def digest(name):\n    return hashlib.new(name)\n"
                   "def make(bits=4096):\n    return rsa.generate_private_key(65537, bits)\n"
                   "def opaque(n):\n    return hashlib.new(n)\n",
        "main.py": "from util import digest, make, opaque\nimport util\n"
                   "digest('sha256')\nutil.digest('md5')\nmake()\nmake(1024)\nopaque(input())\n",
    })
    assert found == {("util.py", 4, "SHA-256"), ("util.py", 4, "MD5"), ("util.py", 6, "RSA-4096"),
                     ("util.py", 6, "RSA-1024"), ("util.py", 8, "unknown")}


def test_one_unknown_caller_prevents_any_conclusion(tmp_path):
    found = run(tmp_path, {
        "u.py": "import hashlib\ndef digest(name):\n    return hashlib.new(name)\n",
        "a.py": "from u import digest\ndigest('sha256')\n",
        "b.py": "from u import digest\ndigest(choose())\n",
    })
    assert found == {("u.py", 3, "unknown")}


def test_a_project_file_never_hides_a_real_library(tmp_path):
    found = run(tmp_path, {
        "api/jwt.py": "decode = None\n",
        "app.py": "import jwt\njwt.decode(t, options={'verify_signature': False})\n",
    })
    assert found == {("app.py", 2, "JWT-unverified")}


def test_circular_imports_do_not_loop(tmp_path):
    run(tmp_path, {"a.py": "from b import X\nimport hashlib\nhashlib.new(X)\n", "b.py": "from a import X\n"})


def test_javascript_modules_and_own_package(tmp_path):
    found = run(tmp_path, {
        "package.json": '{"name": "jsonwebtoken"}',
        "index.js": "module.exports = {};\n",
        "test/a.js": "const jwt = require('../');\njwt.sign(p, k, {algorithm: 'RS256'});\n",
        "src/config.ts": "export const ALG = 'md5';\nexport const BITS = 1024;\n",
        "src/cfg.js": "const ALG = 'sha1';\nmodule.exports = { ALG };\nexports.CIPHER = 'des-ecb';\n",
        "src/use.ts": "import { createHash, generateKeyPairSync, createCipheriv } from 'crypto';\n"
                      "import { ALG, BITS } from './config.js';\nimport * as cfg from './cfg';\n"
                      "const { CIPHER } = require('./cfg');\ncreateHash(ALG);\ncreateHash(cfg.ALG);\n"
                      "generateKeyPairSync('rsa', { modulusLength: BITS });\ncreateCipheriv(CIPHER, k, null);\n",
    })
    assert found == {("test/a.js", 2, "RSA"), ("src/use.ts", 5, "MD5"), ("src/use.ts", 6, "SHA-1"),
                     ("src/use.ts", 7, "RSA-1024"), ("src/use.ts", 8, "DES-ECB")}


@pytest.mark.parametrize("specifier", ["../../outside", "./absent"])
def test_unresolvable_relative_imports_stay_unknown(tmp_path, specifier):
    found = run(tmp_path, {"a.js": f"const {{ ALG }} = require('{specifier}');\n"
                                   "require('crypto').createHash(ALG);\n"})
    assert found == {("a.js", 2, "unknown")}


def test_java_constants_from_another_class(tmp_path):
    found = run(tmp_path, {
        "p/Config.java": 'package p; class Config { public static final String HASH = "MD5"; '
                         'static final int BITS = 1024; String mutable = "SHA-1"; }',
        "p/Use.java": "package p;\nimport java.security.*;\nimport static p.Config.HASH;\nclass Use { void f() throws Exception {\n"
                      "  MessageDigest.getInstance(Config.HASH);\n  MessageDigest.getInstance(HASH);\n"
                      "  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n  g.initialize(Config.BITS);\n"
                      "  MessageDigest.getInstance(Config.mutable);\n} }\n",
    })
    assert found == {("p/Use.java", 5, "MD5"), ("p/Use.java", 6, "MD5"), ("p/Use.java", 7, "RSA-1024"),
                     ("p/Use.java", 9, "unknown")}
