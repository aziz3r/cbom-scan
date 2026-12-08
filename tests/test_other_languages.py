"""Verdicts relus et figés pour JavaScript, TypeScript et Java.

Chaque ligne : (cas, fichier, code, constats attendus, nombre de zones aveugles).
Les cas « PIÈGE » ne doivent rien produire.
"""

import pytest

from cbomscan.analyzers.java_analyzer import JavaAnalyzer
from cbomscan.analyzers.javascript_analyzer import JavaScriptAnalyzer
from cbomscan.config import Config
from cbomscan.policy import evaluate

ANALYZERS = {".js": JavaScriptAnalyzer(), ".ts": JavaScriptAnalyzer(), ".java": JavaAnalyzer()}

JAVASCRIPT = [
    ('createHash md5 require', 'x.js',
     "const crypto = require('crypto'); crypto.createHash('md5').update(data).digest('hex');",
     [('MD5', 'CR001')], 0),
    ('import nommé aliasé', 'x.js',
     "import { createHash as h } from 'node:crypto'; h('sha1');",
     [('SHA-1', 'CR002')], 0),
    ('déstructuration require', 'x.js',
     "const { createHash } = require('crypto'); createHash('SHA-256');",
     [('SHA-256', 'OK001')], 0),
    ('mot de passe haché', 'x.js',
     "import crypto from 'crypto'; function hashPassword(password) { return crypto.createHash('sha256').update(password).digest(); }",
     [('SHA-256', 'CR010')], 0),
    ('mot de passe via variable', 'x.js',
     "import * as c from 'crypto'; const h = c.createHash('md5'); h.update(userPassword);",
     [('MD5', 'CR010')], 0),
    ('createHmac', 'x.js',
     "const c = require('crypto'); c.createHmac('sha1', key);",
     [('HMAC-SHA-1', 'RV001')], 0),
    ('cipher ecb', 'x.js',
     "const c = require('crypto'); c.createCipheriv('aes-256-ecb', key, null);",
     [('AES-256-ECB', 'CR004')], 0),
    ('cipher gcm const', 'x.js',
     "const c = require('crypto'); const ALG = 'aes-256-gcm'; c.createCipheriv(ALG, key, iv);",
     [('AES-256-GCM', 'OK001')], 0),
    ('createCipher déprécié', 'x.js',
     "const c = require('crypto'); c.createCipher('des-ede3-cbc', pw);",
     [('3DES-CBC', 'CR013'), ('MD5', 'CR001')], 0),
    ('cipher inconnu', 'x.js',
     "const c = require('crypto'); function f(a) { c.createCipheriv(a, k, iv); }",
     [('unknown', 'RV004')], 0),
    ('rsa 1024', 'x.js',
     "const { generateKeyPairSync } = require('crypto'); const SIZE = 1024; generateKeyPairSync('rsa', { modulusLength: SIZE });",
     [('RSA-1024', 'CR005')], 0),
    ('ec / ed25519 / mlkem', 'x.js',
     "const c = require('crypto'); c.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); c.generateKeyPair('ed25519', cb); c.generateKeyPairSync('ml-kem-768');",
     [('EC P-256', 'PQ003'), ('Ed25519', 'PQ002'), ('ML-KEM-768', 'OK001')], 0),
    ('dh', 'x.js',
     "const c = require('crypto'); c.createDiffieHellman(1024); c.getDiffieHellman('modp14'); c.createECDH('secp256k1');",
     [('DH-1024', 'CR005'), ('DH-2048', 'PQ001'), ('ECDH secp256k1', 'PQ001')], 0),
    ('signature sha1', 'x.js',
     "const c = require('crypto'); c.createSign('RSA-SHA1');",
     [('SHA-1', 'CR002')], 0),
    ('pbkdf2', 'x.js',
     "const c = require('crypto'); c.pbkdf2Sync(pw, salt, 1000, 64, 'sha512');",
     [('PBKDF2', 'CR011')], 0),
    ('rsa pkcs1', 'x.js',
     "const c = require('crypto'); c.publicEncrypt({ key: k, padding: c.constants.RSA_PKCS1_PADDING }, data);",
     [('RSA', 'RV003')], 0),
    ('webcrypto global', 'x.js',
     "await crypto.subtle.digest('SHA-1', data); await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 4096, hash: 'SHA-256' }, true, ['encrypt']);",
     [('SHA-1', 'CR002'), ('RSA-4096', 'PQ001')], 0),
    ('webcrypto aes/ecdsa/pbkdf2', 'x.js',
     "window.crypto.subtle.generateKey({name:'AES-GCM', length: 256}, true, u); crypto.subtle.generateKey({name:'ECDSA', namedCurve:'P-384'}, true, u); crypto.subtle.deriveKey({name:'PBKDF2', hash:'SHA-256', iterations: 100000, salt}, k, a, false, u);",
     [('AES-256-GCM', 'OK001'), ('ECDSA P-384', 'PQ002'), ('PBKDF2', 'CR011')], 0),
    ('tls rejectUnauthorized', 'x.js',
     "const https = require('https'); new https.Agent({ rejectUnauthorized: false });",
     [('TLS-unverified', 'CR008')], 0),
    ('tls env', 'x.js',
     "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
     [('TLS-unverified', 'CR008')], 0),
    ('tls minVersion', 'x.js',
     "tls.connect({ minVersion: 'TLSv1' }); tls.connect({ minVersion: 'TLSv1.2' });",
     [('TLSv1.0', 'CR007')], 0),
    ('jwt none', 'x.js',
     "const jwt = require('jsonwebtoken'); jwt.sign(p, k, { algorithm: 'none' });",
     [('JWT-none', 'CR009')], 0),
    ('jwt verify', 'x.js',
     "import jwt from 'jsonwebtoken'; jwt.verify(t, k, { algorithms: ['RS256', 'HS256'] }); jwt.verify(t, k);",
     [('RSA', 'PQ002'), ('HMAC-SHA-256', 'OK001'), ('unknown', 'RV004')], 0),
    ('crypto-js', 'x.js',
     "import CryptoJS from 'crypto-js'; CryptoJS.MD5(password); CryptoJS.HmacSHA1(m, k); CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.ECB }); CryptoJS.PBKDF2(pw, s);",
     [('MD5', 'CR010'), ('HMAC-SHA-1', 'RV001'), ('AES-ECB', 'CR004'), ('PBKDF2', 'CR011')], 0),
    ('crypto-js sous-module', 'x.js',
     "const md5 = require('crypto-js/md5'); md5('x');",
     [('MD5', 'CR001')], 0),
    ('math random secret', 'x.js',
     'function makeToken() { return Math.random().toString(36); } const x = Math.random();',
     [('insecure-random', 'CR012')], 0),
    ('bcrypt', 'x.js',
     "const bcrypt = require('bcryptjs'); bcrypt.hash(pw, 12);",
     [('bcrypt', 'OK001')], 0),
    ('typescript', 'x.ts',
     "import crypto = require('crypto'); const alg: string = 'md5' as const; crypto.createHash(alg!);",
     [('MD5', 'CR001')], 0),
    ('PIÈGE commentaire/chaîne', 'x.js',
     '// crypto.createHash(\'md5\')\nconst s = "createHash(\'md5\')";',
     [], 0),
    ('PIÈGE fonction maison', 'x.js',
     "function createHash(a) { return a; } createHash('md5');",
     [], 0),
    ('PIÈGE autre module', 'x.js',
     "const crypto = require('./utils/crypto'); crypto.createHash('md5');",
     [], 0),
    ('PIÈGE paramètre', 'x.js',
     "const crypto = require('crypto'); function f(crypto) { crypto.createHash('md5'); }",
     [], 0),
    ('PIÈGE Math local', 'x.js',
     "const Math = require('./m'); const token = Math.random();",
     [], 0),
    ('aveugle', 'x.js',
     "eval(code); require(name); new Function(src); const f = require('node-forge'); const c = require('crypto'); c['create' + kind]('md5');",
     [], 5),
]

JAVA = [
    ('MessageDigest md5', 'A.java',
     'import java.security.MessageDigest; class A { void f() throws Exception { MessageDigest.getInstance("MD5"); } }',
     [('MD5', 'CR001')], 0),
    ('constante + wildcard', 'A.java',
     'import java.security.*; class A { static final String ALG = "SHA-1"; void f() throws Exception { MessageDigest.getInstance(ALG); } }',
     [('SHA-1', 'CR002')], 0),
    ('mot de passe', 'A.java',
     'import java.security.MessageDigest; class A { byte[] f(String password) throws Exception { MessageDigest md = MessageDigest.getInstance("SHA-256"); md.update(password.getBytes()); return md.digest(); } }',
     [('SHA-256', 'CR010')], 0),
    ('qualifié', 'A.java',
     'class A { void f() throws Exception { java.security.MessageDigest.getInstance("MD5"); } }',
     [('MD5', 'CR001')], 0),
    ('cipher', 'A.java',
     'import javax.crypto.Cipher; class A { void f() throws Exception { Cipher.getInstance("AES"); Cipher.getInstance("AES/GCM/NoPadding"); Cipher.getInstance("DES/CBC/PKCS5Padding"); Cipher.getInstance("RSA/ECB/PKCS1Padding"); Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); } }',
     [('AES-ECB', 'CR004'), ('AES-GCM', 'RV005'), ('DES-CBC', 'CR003'), ('RSA', 'RV003'), ('RSA', 'PQ001')], 0),
    ('rsa 1024', 'A.java',
     'import java.security.KeyPairGenerator; class A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024); } }',
     [('RSA-1024', 'CR005')], 0),
    ('ec courbe', 'A.java',
     'import java.security.KeyPairGenerator; import java.security.spec.ECGenParameterSpec; class A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1")); } }',
     [('EC P-256', 'PQ003')], 0),
    ('keygen/mac/agreement', 'A.java',
     'import javax.crypto.*; class A { void f() throws Exception { KeyGenerator k = KeyGenerator.getInstance("AES"); k.init(256); Mac.getInstance("HmacSHA1"); KeyAgreement.getInstance("ECDH"); } }',
     [('AES-256', 'OK001'), ('HMAC-SHA-1', 'RV001'), ('ECDH', 'PQ001')], 0),
    ('signature', 'A.java',
     'import java.security.Signature; class A { void f() throws Exception { Signature.getInstance("SHA1withRSA"); Signature.getInstance("SHA256withECDSA"); Signature.getInstance("Ed25519"); } }',
     [('SHA-1', 'CR002'), ('RSA', 'PQ002'), ('SHA-256', 'OK001'), ('ECDSA', 'PQ002'), ('Ed25519', 'PQ002')], 0),
    ('pbkdf2', 'A.java',
     'import javax.crypto.SecretKeyFactory; import javax.crypto.spec.PBEKeySpec; class A { void f(char[] p, byte[] s) throws Exception { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); new PBEKeySpec(p, s, 1000, 256); } }',
     [('PBKDF2', 'CR011')], 0),
    ('ssl', 'A.java',
     'import javax.net.ssl.SSLContext; class A { void f() throws Exception { SSLContext.getInstance("TLSv1"); SSLContext.getInstance("TLSv1.3"); SSLContext.getInstance("TLS"); } }',
     [('TLSv1.0', 'CR007'), ('TLSv1.3', 'OK001')], 0),
    ('trustmanager vide', 'A.java',
     'import javax.net.ssl.X509TrustManager; class T implements X509TrustManager { public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { } }',
     [('TLS-unverified', 'CR008')], 0),
    ('hostname verifier', 'A.java',
     'import javax.net.ssl.HttpsURLConnection; class A { void f(HttpsURLConnection c) { c.setHostnameVerifier((h, s) -> true); } }',
     [('TLS-unverified', 'CR008')], 0),
    ('libs', 'A.java',
     'import org.apache.commons.codec.digest.DigestUtils; import com.google.common.hash.Hashing; class A { void f(String password) { DigestUtils.md5Hex(password); Hashing.sha1(); } }',
     [('MD5', 'CR010'), ('SHA-1', 'CR002')], 0),
    ('random', 'A.java',
     'import java.util.Random; class A { String newToken() { Random r = new Random(); return "" + r.nextInt(); } int dice() { return new Random().nextInt(6); } }',
     [('insecure-random', 'CR012')], 0),
    ('dynamique', 'A.java',
     'import java.security.MessageDigest; class A { void f(String alg) throws Exception { MessageDigest.getInstance(alg); Class.forName(alg); } }',
     [('unknown', 'RV004')], 2),
    ('PIÈGE classe locale', 'A.java',
     'class MessageDigest { static void getInstance(String s) {} } class A { void f() { MessageDigest.getInstance("MD5"); } }',
     [], 0),
    ('PIÈGE sans import', 'A.java',
     'class A { void f() { Cipher.getInstance("DES"); } }',
     [], 0),
    ('PIÈGE autre paquet', 'A.java',
     'import com.acme.Cipher; class A { void f() { Cipher.getInstance("DES"); } }',
     [], 0),
    ('PIÈGE commentaire', 'A.java',
     'import java.security.MessageDigest; class A { /* MessageDigest.getInstance("MD5") */ String s = "getInstance(MD5)"; }',
     [], 0),
]

JAVASCRIPT += [
    ('chiffrements OpenSSL', 'x.js',
     "const c = require('crypto'); c.createCipheriv('rc4', k, ''); c.createCipheriv('rc2-cbc', k, iv); c.createCipheriv('bf-cbc', k, iv); c.createCipheriv('chacha20-poly1305', k, iv); c.createCipheriv('camellia-256-cbc', k, iv); c.createCipheriv('aes256', k, iv); c.createCipheriv('zz', k, iv);",
     [('RC4', 'CR003'), ('RC2-CBC', 'CR003'), ('Blowfish-CBC', 'CR013'), ('ChaCha20-Poly1305', 'OK001'), ('Camellia-CBC', 'RV002'), ('AES-256-CBC', 'RV002'), ('unknown', 'RV004')], 0),
    ('sous-modules crypto-js', 'x.js',
     "const h = require('crypto-js/hmac-sha256'); h(m, k); const t = require('crypto-js/tripledes'); t.encrypt(m, k);",
     [('HMAC-SHA-256', 'OK001'), ('3DES-CBC', 'CR013')], 0),
    ('constantes calculées', 'x.js',
     "const c = require('crypto'); const BITS = 512 * 2; const A = 'sha' + '1'; c.generateKeyPairSync('rsa', {modulusLength: BITS}); c.createHash(A); c.createHash(`md5`); c.createDiffieHellman(1 << 10);",
     [('RSA-1024', 'CR005'), ('SHA-1', 'CR002'), ('MD5', 'CR001'), ('DH-1024', 'CR005')], 0),
    ('dsa dh x25519 ml-dsa', 'x.js',
     "const c = require('crypto'); c.generateKeyPairSync('dsa', {modulusLength: 1024}); c.generateKeyPairSync('dh', {primeLength: 2048}); c.generateKeyPairSync('x25519'); c.generateKeyPairSync('ml-dsa-65'); c.generateKeyPairSync(kind);",
     [('DSA-1024', 'CR005'), ('DH-2048', 'PQ001'), ('X25519', 'PQ001'), ('ML-DSA-65', 'OK001'), ('unknown', 'RV004')], 0),
    ('aes generateKey, scrypt, hkdf, sign', 'x.js',
     "const c = require('crypto'); c.generateKeySync('aes', {length: 128}); c.scryptSync(p, s, 32); c.hkdfSync('sha256', k, s, i, 32); c.sign('sha1', d, k);",
     [('AES-128', 'IN002'), ('scrypt', 'OK001'), ('HKDF', 'OK001'), ('SHA-1', 'CR002')], 0),
    ('webcrypto hmac/ed25519/mlkem', 'x.js',
     "crypto.subtle.generateKey({name: 'HMAC', hash: {name: 'SHA-1'}}, true, u); crypto.subtle.generateKey('Ed25519', true, u); crypto.subtle.generateKey({name: 'ML-KEM-768'}, true, u); crypto.subtle.importKey('raw', k, {name: 'RSA-PSS'}, true, u); crypto.subtle.digest(alg, d);",
     [('HMAC-SHA-1', 'RV001'), ('Ed25519', 'PQ002'), ('ML-KEM-768', 'OK001'), ('RSA', 'PQ002'), ('unknown', 'RV004')], 0),
    ('argon2 et déstructuration', 'x.js',
     "import * as argon2 from 'argon2'; argon2.hash(pw); const { webcrypto } = require('crypto'); const { subtle } = webcrypto; subtle.digest('SHA-256', d);",
     [('Argon2id', 'OK001'), ('SHA-256', 'OK001')], 0),
    ('paramètre fléché', 'x.js',
     "const c = require('crypto'); const f = c => c.createHash('md5');",
     [], 0),
    ('empreinte et kdf', 'x.js',
     "const c = require('crypto'); function keyFingerprint(k) { return c.createHash('sha1').update(k); } function deriveKey(p) { return c.createHash('md5'); }",
     [('SHA-1', 'RV007'), ('MD5', 'CR001')], 0),
]

JAVA += [
    ('protocoles activés', 'A.java',
     'import javax.net.ssl.*; class A { void f() throws Exception { socket.setEnabledProtocols(new String[]{"TLSv1", "TLSv1.2"}); } }',
     [('TLSv1.0', 'CR007')], 0),
    ('math random', 'A.java',
     'import java.security.*; import javax.crypto.*; class A { void f() throws Exception { long sessionToken = (long) Math.random(); } }',
     [('insecure-random', 'CR012')], 0),
    ('arithmétique et champ', 'A.java',
     'import java.security.KeyPairGenerator; class A { static final int HALF = 512; void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("R" + "SA"); g.initialize(HALF * 2); } }',
     [('RSA-1024', 'CR005')], 0),
    ('champ qualifié', 'A.java',
     'import java.security.MessageDigest; class A { static final String ALG = "MD5"; void f() throws Exception { MessageDigest.getInstance(A.ALG); } }',
     [('MD5', 'CR001')], 0),
    ('affectation puis usage', 'A.java',
     'import java.security.*; import javax.crypto.*; class A { void f() throws Exception { String alg; alg = "SHA-1"; MessageDigest.getInstance(alg); } }',
     [('unknown', 'RV004')], 1),
    ('keygen des / hmac, factory', 'A.java',
     'import java.security.*; import javax.crypto.*; class A { void f() throws Exception { KeyGenerator.getInstance("DES"); KeyGenerator.getInstance("HmacMD5"); SecretKeyFactory.getInstance("DESede"); } }',
     [('DES', 'CR003'), ('HMAC-MD5', 'RV001'), ('3DES', 'CR013')], 0),
    ('cipher aes_256 et inconnu', 'A.java',
     'import java.security.*; import javax.crypto.*; class A { void f() throws Exception { Cipher.getInstance("AES_256/GCM/NoPadding"); Cipher.getInstance("ZUC"); Cipher.getInstance("ChaCha20-Poly1305"); Cipher.getInstance("RC4"); } }',
     [('AES-256-GCM', 'OK001'), ('unknown', 'RV004'), ('ChaCha20-Poly1305', 'OK001'), ('RC4', 'CR003')], 0),
    ('signature et clé inconnues', 'A.java',
     'import java.security.*; import javax.crypto.*; class A { void f() throws Exception { Signature.getInstance("Mystery"); KeyPairGenerator.getInstance("Mystery"); MessageDigest.getInstance("Mystery"); } }',
     [('unknown', 'RV004'), ('unknown', 'RV004'), ('unknown', 'RV004')], 0),
    ('secretkeyspec', 'A.java',
     'import javax.crypto.spec.SecretKeySpec; class A { Object f(byte[] k) { return new SecretKeySpec(k, "Blowfish"); } }',
     [('Blowfish', 'CR013')], 0),
    ('kdf et empreinte', 'A.java',
     'import java.security.MessageDigest; class A { void deriveKey() throws Exception { MessageDigest.getInstance("SHA-1"); } void fingerprint() throws Exception { MessageDigest.getInstance("MD5"); } }',
     [('SHA-1', 'CR002'), ('MD5', 'RV007')], 0),
    ('verify permissif', 'A.java',
     'import javax.net.ssl.HostnameVerifier; class V implements HostnameVerifier { public boolean verify(String h, javax.net.ssl.SSLSession s) { return true; } }',
     [('TLS-unverified', 'CR008')], 0),
    ('allow all', 'A.java',
     'import org.apache.http.conn.ssl.SSLConnectionSocketFactory; class A { Object v = SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER; }',
     [('TLS-unverified', 'CR008')], 0),
    ('bibliothèque tierce', 'A.java',
     'import io.jsonwebtoken.Jwts; class A {}',
     [], 1),
]

# ── Motifs trouvés sur du code réel (crypto-js, commons-codec, jjwt) ─────────
JAVASCRIPT += [
    ("CryptoJS global avec alias", "x.js",
     "YUI.add('t', function (Y) { var C = CryptoJS; C.SHA1('a'); C.TripleDES.encrypt(m, k, { mode: C.mode.ECB }); });",
     [("SHA-1", "CR002"), ("3DES-ECB", "CR004")], 0),
    ("CryptoJS API progressive", "x.js",
     "var C = CryptoJS; C.algo.MD5.create(); C.algo.AES.createEncryptor(key, { iv: iv }); C.RC4.encrypt(m, k);",
     [("MD5", "CR001"), ("AES-CBC", "RV002"), ("RC4", "CR003")], 0),
    ("PIÈGE CryptoJS local", "x.js", "var CryptoJS = require('./maison'); CryptoJS.MD5('a');", [], 0),
]
JAVA += [
    ("classe du même paquet", "A.java",
     "package org.apache.commons.codec.digest; class T { void f() { DigestUtils.md5Hex(\"a\"); DigestUtils.getSha1Digest(); } }",
     [("MD5", "CR001"), ("SHA-1", "CR002")], 0),
    ("PIÈGE autre paquet sans import", "A.java",
     "package com.acme.digest; class T { void f() { DigestUtils.md5Hex(\"a\"); } }", [], 0),
    ("la bibliothèque elle-même n'est pas une zone aveugle", "A.java",
     "package io.jsonwebtoken.impl; import io.jsonwebtoken.Claims; class T {}", [], 0),
]

JAVASCRIPT += [
    ("CryptoJS SHA3 suit outputLength", "x.js",
     "var C = CryptoJS; C.SHA3('a', { outputLength: 224 }); C.algo.SHA3.create({ outputLength: 256 }); C.SHA3('a');",
     [("SHA3-224", "OK001"), ("SHA3-256", "OK001"), ("SHA3-512", "OK001")], 0),
    ("CryptoJS mot de passe : clé dérivée avec MD5", "x.js",
     "CryptoJS.AES.encrypt(message, 'mot de passe');", [("AES-CBC", "RV002"), ("MD5", "CR001")], 0),
    ("CryptoJS mot de passe avec hasher explicite", "x.js",
     "CryptoJS.AES.encrypt(message, 'mot de passe', { hasher: CryptoJS.algo.SHA256 });", [("AES-CBC", "RV002")], 0),
    ("CryptoJS clé binaire", "x.js", "CryptoJS.AES.encrypt(message, key, { iv: iv });", [("AES-CBC", "RV002")], 0),
]


@pytest.mark.parametrize("label, path, code, expected, blind", JAVASCRIPT + JAVA,
                         ids=[c[0] for c in JAVASCRIPT + JAVA])
def test_verdict(label, path, code, expected, blind):
    analysis = ANALYZERS[path[path.rfind("."):]].inspect(code.encode(), path)
    assert not analysis.has_error
    assert [(f.asset.display_name, f.rule_id) for f in (evaluate(a, Config()) for a in analysis.assets)] == expected
    assert len(analysis.blind_spots) == blind
    if label.startswith("PIÈGE"):
        assert analysis.assets == []


# ── Robustesse : mêmes exigences que pour Python ─────────────────────────────
from hypothesis import HealthCheck, given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

FUZZ = settings(max_examples=120, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from(sorted(ANALYZERS)), st.text())
def test_arbitrary_text_never_crashes(suffix, code):
    ANALYZERS[suffix].inspect(code.encode("utf-8", "surrogatepass"), f"x{suffix}")


@FUZZ
@given(st.sampled_from(JAVASCRIPT + JAVA), st.data())
def test_corrupted_real_code_never_crashes(case, data):
    _, path, code, _, _ = case
    start = data.draw(st.integers(0, len(code)))
    end = data.draw(st.integers(start, min(len(code), start + 80)))
    noise = data.draw(st.text(alphabet="()[]{}\"'`\\\n :=,.;#/*<>@", max_size=8))
    mutated = code[:start] + noise + code[end:]
    for asset in ANALYZERS[path[path.rfind("."):]].inspect(mutated.encode(), path).assets:
        assert 1 <= asset.line <= mutated.count("\n") + 1


@pytest.mark.parametrize("path, code", [
    ("x.js", "f(" * 5000 + ")" * 5000),
    ("x.java", "class A { void f() { " + "g(" * 5000 + ")" * 5000 + "; } }"),
    ("x.js", "const c = require('crypto');\n" + "function f() {\n" + "  const h = c.createHash('md5'); h.update(x);\n" * 6000 + "}\n"),
    ("x.java", "import java.security.MessageDigest; class A { void f() throws Exception {\n"
               + "MessageDigest m = MessageDigest.getInstance(\"MD5\"); m.update(x);\n" * 6000 + "} }"),
    ("x.js", "x = " + "[" * 3000 + "]" * 3000),
    ("x.js", "const a = require('crypto');\n" + "let v = a;\n" * 20000 + "v.createHash('md5');\n"),
], ids=["js appels imbriqués", "java appels imbriqués", "js affectations", "java affectations",
        "js listes", "js réaffectations"])
def test_hostile_input_stays_fast(path, code):
    import time

    started = time.perf_counter()
    ANALYZERS[path[path.rfind("."):]].inspect(code.encode(), path)
    assert time.perf_counter() - started < 15
