"""Filet de sécurité textuel : il signale, sans jamais bloquer ni noter."""

import time

import pytest

from cbomscan.analyzers import generic
from cbomscan.config import Config
from cbomscan.reporters import cbom, markdown
from cbomscan.scanner import scan


def found(code, language="Go"):
    return [a.algorithm for a in generic.inspect(code, "f", language)]


@pytest.mark.parametrize("language, code, expected", [
    ("Go", "h := md5.Sum(data)", ["MD5"]),
    ("Go", "s := sha1.New()", ["SHA-1"]),
    ("Go", "b, _ := des.NewCipher(key)", ["DES"]),
    ("Go", "b, _ := des.NewTripleDESCipher(key)", ["3DES"]),
    ("Go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)", ["RSA"]),
    ("Go", "cfg := &tls.Config{InsecureSkipVerify: true}", ["TLS-unverified"]),
    ("Go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}", ["TLSv1.0"]),
    ("PHP", "$h = md5($password);", ["MD5"]),
    ("PHP", "openssl_encrypt($d, 'des-ede3-cbc', $k);", ["3DES"]),
    ("PHP", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);", ["TLS-unverified"]),
    ("C#", "var m = MD5.Create(); var t = new TripleDESCryptoServiceProvider();", ["3DES", "MD5"]),
    ("C#", "var d = new DESCryptoServiceProvider();", ["DES"]),
    ("C#", "var e = ECDsa.Create(); var x = new ECDiffieHellmanCng();", ["ECDH", "ECDSA"]),
    ("C#", "ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;", ["TLSv1.1"]),
    ("C/C++", "EVP_DigestInit(ctx, EVP_sha1()); DES_set_key(&k, &s);", ["DES", "SHA-1"]),
    ("C/C++", "SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);", ["TLS-unverified"]),
    ("Ruby", "Digest::MD5.hexdigest(x); OpenSSL::Cipher.new('rc4')", ["MD5", "RC4"]),
    ("Kotlin", 'Cipher.getInstance("DESede/ECB/PKCS5Padding")', ["3DES"]),
    ("Kotlin", 'Signature.getInstance("SHA1withRSA")', ["RSA", "SHA-1"]),
    ("Swift", "CC_MD5(bytes, length, &digest)", ["MD5"]),
    ("Rust", "fn f<'a>(x: &'a str) { Md5::new(); }", ["MD5"]),
    ("PowerShell", "$h = [System.Security.Cryptography.MD5]::Create()", ["MD5"]),
])
def test_risky_names_are_found(language, code, expected):
    assert sorted(found(code, language)) == expected


@pytest.mark.parametrize("language, code", [
    ("Go", "// md5 est interdit, ne pas utiliser RSA"),
    ("Go", "/* md5\n rsa.GenerateKey */"),
    ("PHP", "# ancien code : md5($x)"),
    ("Ruby", "=begin\nDigest::MD5\n=end"),
    ("Lua", "--[[ md5 ]] local a = 1 -- rc4"),
    ("Go", 'log.Print("liste des fichiers en md5")'),
    ("Go", "des := description; LISTE_DES_FICHIERS := 1"),
    ("Go", "design(); desktop(); address(); dsaster(); orsay()"),
    ("Go", "sha256.Sum256(data); aes.NewCipher(key); cfg.MinVersion = tls.VersionTLS12"),
    ("C/C++", "SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);"),
    ("C/C++", "SSL_CTX_set_min_proto_version(ctx, TLSv1_2_VERSION);"),
    ("Rust", "MlDsaVariant::MlDsa44; KeyType::ML_DSA_65; SlhDsa::new(); ml_dsa_87(); HashMlDsa44;"),
    ("Ruby", "if ctx.verify_mode != OpenSSL::SSL::VERIFY_NONE"),
    ("C/C++", "if (mode == SSL_VERIFY_NONE) return; switch (m) { case SSL_VERIFY_NONE: break; }"),
    ("C/C++", "if (SSL_VERIFY_NONE == mode) return;"),
    ("PHP", "password_hash($p, PASSWORD_DEFAULT); $x = CRYPT_BLOWFISH;"),
])
def test_prose_comments_and_safe_code_are_ignored(language, code):
    assert found(code, language) == []


def test_a_comment_marker_inside_a_string_does_not_hide_the_code():
    assert found('url := "http://x"; md5.Sum(d)') == ["MD5"]


def test_lines_are_preserved_after_a_block_comment():
    assert generic.inspect("/*\n\n*/\nmd5.Sum(d)", "f", "Go")[0].line == 4


def test_repetitions_are_capped_with_the_total():
    assets = generic.inspect("md5.Sum(d)\n" * 40, "f", "Go")
    assert len(assets) == generic.MAX_LINES_PER_ALGORITHM and "40 lignes" in assets[-1].symbol


@pytest.mark.parametrize("code", ['"\\' * 100_000, "/*" * 100_000, '"' + "a " * 200_000, "'" * 200_000])
def test_hostile_input_stays_fast(code):
    started = time.perf_counter()
    generic.inspect(code, "f", "Go")
    assert time.perf_counter() - started < 5


def test_findings_never_block_nor_score(write, tmp_path):
    write("p/main.go", "md5.Sum(d)\nrsa.GenerateKey(r, 1024)\ncfg.InsecureSkipVerify = true\n")
    result = scan(tmp_path / "p", strict_pqc=True, min_score=100)
    assert {f.rule_id for f in result.findings} == {"GN001"}
    assert all(f.severity.value == "review" and not f.blocking and f.priority is None for f in result.findings)
    assert result.gate.passed and result.verdict == "partial"
    assert (result.scores.hygiene, result.scores.pqc) == (None, None)
    assert "recherche textuelle" in markdown.render(result)
    document = cbom.render(result)
    assert "confiance=low" in document and "GN001" in document


def test_analysed_code_keeps_its_own_verdict_and_score(write, tmp_path):
    write("p/a.py", "import hashlib\nhashlib.sha256(b'')\n")
    write("p/b.go", "md5.Sum(d)\n")
    result = scan(tmp_path / "p")
    assert (result.scores.hygiene, result.gate.passed) == (100, True)


def test_fail_on_incomplete_still_blocks(write, tmp_path):
    write("p/b.go", "x := 1\n")
    assert not scan(tmp_path / "p", fail_on_incomplete=True).gate.passed


def test_disabling_the_rule_turns_the_search_off(write, tmp_path):
    write("p/main.go", "md5.Sum(d)\n")
    result = scan(tmp_path / "p", Config(disabled_rules=["GN001"]))
    assert result.findings == [] and result.coverage.unsupported == {"Go": 1}


def test_inline_exception_applies(write, tmp_path):
    write("p/main.go", 'md5.Sum(d) // cbom-scan: ignore[GN001] reason="somme de contrôle"\n')
    assert scan(tmp_path / "p").findings[0].suppressed


def test_headers_are_no_longer_invisible(write, tmp_path):
    write("p/crypto.h", "#include <openssl/md5.h>\n")
    result = scan(tmp_path / "p")
    assert result.coverage.unsupported == {"C/C++": 1} and result.findings[0].asset.algorithm == "MD5"
