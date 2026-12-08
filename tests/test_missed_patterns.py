"""Oublis trouvés en comparant avec CBOMkit (benchmarks/REVIEW.md, section 11)."""

import time

import pytest

from cbomscan.analyzers.java_analyzer import JavaAnalyzer
from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.config import Config
from cbomscan.policy import evaluate

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec\n"


def python(code):
    assets, _ = PythonAnalyzer().analyze(code.encode(), "a.py")
    return [(a.display_name, a.line) for a in assets]


def java(code):
    source = "import java.security.*;\nimport javax.crypto.*;\nimport javax.crypto.spec.SecretKeySpec;\n" + code
    return [(a.display_name, a.line - 3) for a in JavaAnalyzer().inspect(source.encode(), "A.java").assets]


@pytest.mark.parametrize("call, expected", [
    ("rsa.RSAPublicNumbers(e, n)", "RSA"), ("rsa.RSAPrivateNumbers(p, q, d, a, b, c, pub)", "RSA"),
    ("dsa.DSAPublicNumbers(y, params)", "DSA"), ("ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())", "EC P-256"),
])
def test_keys_rebuilt_from_their_numbers(call, expected):
    assert python(RSA + call) == [(expected, 2)]


def test_a_rebuilt_key_is_quantum_vulnerable_but_does_not_block():
    asset = PythonAnalyzer().analyze((RSA + "rsa.RSAPublicNumbers(e, n)").encode(), "a.py")[0][0]
    finding = evaluate(asset, Config())
    assert finding.quantum.value == "vulnerable" and not finding.blocking


@pytest.mark.parametrize("name", ["aes_key_wrap", "aes_key_unwrap", "aes_key_wrap_with_padding"])
def test_aes_key_wrapping(name):
    code = f"import os\nfrom cryptography.hazmat.primitives.keywrap import {name}\n{name}(os.urandom(32), data)"
    assert python(code) == [("AES-256", 3)]


def test_java_algorithm_passed_to_a_method_of_the_class():
    code = """class A {
  static final String SHA_1 = "SHA-1";
  static MessageDigest getDigest(String algorithm) throws Exception { return MessageDigest.getInstance(algorithm); }
  static MessageDigest sha1() throws Exception { return getDigest(SHA_1); }
  static MessageDigest md5() throws Exception { return A.getDigest("MD5"); }
  void autre(Helper h, String x) throws Exception { h.getDigest("MD4"); getDigest(x); }
}"""
    assert sorted(java(code)) == [("MD5", 5), ("SHA-1", 4), ("unknown", 3)]


def test_java_algorithm_forwarded_through_several_methods():
    code = """class A {
  private static MessageDigest low(final String a) throws Exception { return MessageDigest.getInstance(a); }
  static MessageDigest middle(final String b) throws Exception { return low(b); }
  static MessageDigest sha1() throws Exception { return middle("SHA-1"); }
  static MessageDigest loop(String c) throws Exception { return loop(c); }
}"""
    assert sorted(java(code)) == [("SHA-1", 4), ("unknown", 2)]


def test_java_wrapper_parameter_may_not_be_first():
    code = """class A {
  Cipher open(int mode, String spec) throws Exception { Cipher c = Cipher.getInstance(spec); return c; }
  void f() throws Exception { this.open(1, "DES/CBC/PKCS5Padding"); }
}"""
    assert ("DES-CBC", 3) in java(code)


@pytest.mark.parametrize("name, expected", [("AES", "AES"), ("HmacSHA256", "HMAC-SHA-256"), ("DES", "DES")])
def test_java_secret_key_creation(name, expected):
    assert java(f'class A {{ Object k(byte[] b) {{ return new SecretKeySpec(b, "{name}"); }} }}') == [(expected, 1)]


def test_java_secret_key_is_not_repeated_beside_its_cipher():
    code = """class A { void f(byte[] b) throws Exception {
  SecretKeySpec k = new SecretKeySpec(b, "AES");
  Cipher.getInstance("AES/GCM/NoPadding");
} }"""
    assert java(code) == [("AES-GCM", 3)]


def test_many_wrappers_stay_fast():
    methods = "".join(f"void m{i}(String a) throws Exception {{ MessageDigest.getInstance(a); m{i}(\"MD5\"); }}\n"
                      for i in range(1500))
    started = time.perf_counter()
    java(f"class A {{\n{methods}}}")
    assert time.perf_counter() - started < 10
