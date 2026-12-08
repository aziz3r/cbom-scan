"""Formats de clés et certificats, et fonctions internes de la sonde TLS."""

import datetime as dt
import socket
import struct
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from cbomscan.analyzers import tls
from cbomscan.analyzers.pki import analyze_pki, certificate_assets, describe_key
from cbomscan.config import Config
from cbomscan.policy import evaluate
from cbomscan.reporters import cbom
from cbomscan.scanner import scan
from conftest import make_certificate, pem_certificate, pem_private_key
from test_pki_tls import _fake_legacy_server


def analyze(data, name):
    assets, notes = analyze_pki(data, name, "." + name.rsplit(".", 1)[-1])
    return [(a.kind, a.algorithm, a.key_size, a.curve, sorted(a.flags)) for a in assets], notes


# ── Clés ─────────────────────────────────────────────────────────────────────
def test_public_keys_pem():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = lambda key: key.public_key().public_bytes(  # noqa: E731
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert analyze(pem(rsa_key), "a.pem")[0] == [("key", "RSA", 2048, None, [])]
    assert analyze(pem(ec.generate_private_key(ec.SECP384R1())), "b.pem")[0] == [("key", "EC", 384, "P-384", [])]
    assert analyze(pem(ed25519.Ed25519PrivateKey.generate()), "c.pem")[0][0][1] == "Ed25519"


def test_ssh_public_keys():
    for key, expected in ((rsa.generate_private_key(public_exponent=65537, key_size=2048), "RSA"),
                          (ed25519.Ed25519PrivateKey.generate(), "Ed25519"),
                          (ec.generate_private_key(ec.SECP256R1()), "EC")):
        data = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        assert analyze(data, "id.pub")[0][0][1] == expected
    assert "illisible" in analyze(b"ssh-rsa pas-de-la-base64", "id.pub")[1][0]


def test_openssh_private_key_and_encrypted_variants():
    key = ed25519.Ed25519PrivateKey.generate()
    openssh = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
    assets, _ = analyze(openssh, "id.key")
    assert assets == [("key", "Ed25519", None, None, ["private-key"])]
    try:  # l'écriture d'une clé OpenSSH chiffrée exige le module bcrypt
        protected = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                      serialization.BestAvailableEncryption(b"x"))
    except Exception:
        protected = None
    if protected:
        assets, _ = analyze(protected, "id2.key")
        assert assets[0][4] == ["private-key"] and assets[0][1] == "unknown"
    legacy = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(b"x"))
    assert b"ENCRYPTED" in legacy and analyze(legacy, "old.key")[0][0][1] == "unknown"


def test_pkcs12_container_is_flagged_without_reading_it():
    key, certificate = make_certificate()
    data = pkcs12.serialize_key_and_certificates(b"x", key, certificate, None, serialization.BestAvailableEncryption(b"p"))
    assert analyze(data, "bundle.p12")[0] == [("key", "unknown", None, None, ["private-key"])]


def test_private_key_report_never_contains_the_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = pem_private_key(key)
    assets, _ = analyze_pki(pem, "k.key", ".key")
    dump = repr([(a.__dict__) for a in assets])
    body = [line.decode() for line in pem.splitlines()[1:-1]]
    assert body and not any(line in dump for line in body)


# ── Certificats ──────────────────────────────────────────────────────────────
class _ClaimsSha1:
    """Enveloppe d'un vrai certificat qui annonce une signature SHA-1.

    Les versions récentes de cryptography refusent d'en produire : on ne peut
    donc pas en fabriquer, mais on peut en lire (autorités anciennes).
    """

    def __init__(self, certificate, self_signed):
        self._certificate, self._self_signed = certificate, self_signed

    @property
    def signature_hash_algorithm(self):
        return hashes.SHA1()

    @property
    def issuer(self):
        return self._certificate.subject if self._self_signed else x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "autre autorité")])

    def __getattr__(self, name):
        return getattr(self._certificate, name)


def test_sha1_signature_is_reported_for_a_leaf_but_not_for_a_self_signed_root():
    _, certificate = make_certificate(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    leaf, _ = certificate_assets(_ClaimsSha1(certificate, False), "leaf.pem", 1)
    assert [a.algorithm for a in leaf] == ["RSA", "SHA-1"]
    assert evaluate(leaf[1], Config()).rule_id == "CR002" and leaf[1].usage == "cert-signature"
    root, notes = certificate_assets(_ClaimsSha1(certificate, True), "root.pem", 1)
    assert [a.algorithm for a in root] == ["RSA"] and "auto-signé" in notes[0]


def test_ed25519_certificate_has_no_signature_hash():
    key = ed25519.Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "e")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now - dt.timedelta(days=1))
                   .not_valid_after(now + dt.timedelta(days=90)).sign(key, None))
    assets, _ = certificate_assets(certificate, "e.pem", 1)
    assert assets[0].algorithm == "Ed25519" and assets[0].extra["signature_hash"] is None


def test_garbage_der_and_unknown_blocks():
    assert "ni PEM ni certificat DER" in analyze(b"\x00\x01\x02", "x.der")[1][0]
    assert analyze(b"-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n", "dh.pem") == ([], [])
    assert analyze(b"rien", "vide.crt")[0] == []


def test_describe_key_unknown_type():
    assert describe_key(object()) == {"algorithm": "unknown"}


def test_certificate_cbom_components_are_linked():
    import json

    _, certificate = make_certificate(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "c.pem").write_bytes(pem_certificate(certificate))
        document = json.loads(cbom.render(scan(Path(directory))))
    kinds = {c["cryptoProperties"]["assetType"] for c in document["components"]}
    assert {"certificate", "algorithm"} <= kinds
    certificate_component = next(c for c in document["components"]
                                 if c["cryptoProperties"]["assetType"] == "certificate")
    reference = certificate_component["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"]
    assert reference in {c["bom-ref"] for c in document["components"]}


def test_cbom_validation_rejects_a_non_conforming_document():
    with pytest.raises(cbom.CbomValidationError):
        cbom.validate('{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "nonsense"}]}')


# ── Sonde TLS : fonctions internes ───────────────────────────────────────────
def parse_hello(data):
    record_type, record_version, length = struct.unpack("!BHH", data[:5])
    assert record_type == 0x16 and length == len(data) - 5
    assert data[5] == 0x01  # ClientHello
    version = struct.unpack("!H", data[9:11])[0]
    session = data[43]
    cursor = 44 + session
    suites_length = struct.unpack("!H", data[cursor:cursor + 2])[0]
    suites = struct.unpack(f"!{suites_length // 2}H", data[cursor + 2:cursor + 2 + suites_length])
    return record_version, version, suites, data[cursor + 2 + suites_length:]


def test_client_hello_structure():
    record_version, version, suites, rest = parse_hello(tls.build_client_hello("exemple.test", tls.TLS12, [0xC02F, 0x002F]))
    assert (record_version, version, suites) == (tls.TLS10, tls.TLS12, (0xC02F, 0x002F))
    assert b"exemple.test" in rest and struct.pack("!H", 0x0403) in rest  # SNI et signature_algorithms
    _, _, _, no_sni = parse_hello(tls.build_client_hello("127.0.0.1", tls.TLS10, [0x002F]))
    assert b"127.0.0.1" not in no_sni and struct.pack("!H", 0x0403) not in no_sni
    ssl3 = tls.build_client_hello("exemple.test", tls.SSL3, [0x002F])
    assert ssl3[1:3] == struct.pack("!H", tls.SSL3) and parse_hello(ssl3)[3] == b"\x01\x00"  # SSLv3 : méthodes de compression, aucune extension
    unicode_host = tls.build_client_hello("bücher.test", tls.TLS12, [0x002F])
    assert b"xn--bcher-kva.test" in unicode_host


def silent_server(behaviour):
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        import threading  # noqa: F401

        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(1)
                try:
                    connection.recv(4096)
                    behaviour(connection)
                except OSError:
                    pass

    import threading

    threading.Thread(target=serve, daemon=True).start()
    return listener


@pytest.mark.parametrize("behaviour", [
    lambda c: None,                                             # ferme sans répondre
    lambda c: c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"),   # pas du TLS
    lambda c: c.sendall(b"\x16\x03\x03\x00\x03\x0e\x00\x00"),   # pas un ServerHello
    lambda c: c.sendall(b"\x16\x03\x03\xff\xff"),               # longueur absurde
    lambda c: c.sendall(b"\x15\x03\x03\x00\x02\x02\x28"),       # alerte fatale
])
def test_probe_treats_unusable_answers_as_refusal(behaviour):
    listener = silent_server(behaviour)
    try:
        assert tls.probe("127.0.0.1", listener.getsockname()[1], tls.TLS12, list(tls.SUITES), 2) is None
    finally:
        listener.close()


def test_probe_rejects_a_different_version_and_an_unoffered_suite():
    listener = _fake_legacy_server(tls.TLS11, 0xFFFF)  # suite non proposée
    try:
        assert tls.probe("127.0.0.1", listener.getsockname()[1], tls.TLS11, list(tls.SUITES), 2) is None
    finally:
        listener.close()


def test_connection_failure_is_an_exception_not_a_refusal():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with pytest.raises(OSError):
        tls.probe("127.0.0.1", port, tls.TLS12, [0x002F], 1)


def test_enumerate_stops_when_the_server_repeats_itself():
    listener = _fake_legacy_server(tls.TLS12, 0x002F)
    try:
        assert tls.enumerate_suites("127.0.0.1", listener.getsockname()[1], tls.TLS12, 2) == [0x002F]
    finally:
        listener.close()


@pytest.mark.parametrize("group, algorithm", [
    ("X25519MLKEM768", "X25519MLKEM768"), ("SecP256r1MLKEM768", "ML-KEM-768"),
    ("mlkem1024", "ML-KEM-1024"), ("X25519", "X25519"), ("X448", "X448"),
    ("ffdhe2048", "DH"), ("secp384r1", "ECDH"), ("P-256", "ECDH"),
])
def test_group_assets(group, algorithm):
    assert tls._group_asset(group, "h:443").algorithm == algorithm


@pytest.mark.parametrize("code, expected", [
    (0x0005, [("RC4", None, None, "encryption"), ("RSA", None, None, "key-establishment")]),
    (0x000A, [("3DES", None, None, "encryption"), ("RSA", None, None, "key-establishment")]),
    (0x0009, [("DES", None, None, "encryption"), ("RSA", None, None, "key-establishment")]),
    (0xC013, [("AES", 128, "CBC", "encryption")]),
    (0xC014, [("AES", 256, "CBC", "encryption")]),
    (0x009D, [("RSA", None, None, "key-establishment")]),
    (0xC02F, []),
])
def test_suite_assets(code, expected):
    found = [(a.algorithm, a.key_size, a.mode, a.usage) for a in tls._suite_assets(code, "h:443")]
    assert found == expected


def test_weak_suites_are_grouped_into_one_finding_per_weakness():
    assets = tls._grouped_suite_assets([0x002F, 0x0035, 0x009C, 0x009D, 0x000A, 0xC02F], "h:443")
    keys = [(a.algorithm, a.key_size, a.mode, a.usage) for a in assets]
    assert len(keys) == len(set(keys))
    rsa_asset = next(a for a in assets if a.algorithm == "RSA")
    assert len(rsa_asset.extra["cipher_suites"]) == 5 and "5 suite(s)" in rsa_asset.symbol


@pytest.mark.parametrize("output, expected", [
    ("Negotiated TLS1.3 group: X25519MLKEM768\n", "X25519MLKEM768"),
    ("Server Temp Key: X25519, 253 bits\n", "X25519"),
    ("Peer Temp Key: ECDH, prime256v1, 256 bits\n", "prime256v1"),
    ("Server Temp Key: NULL\n", None),
    ("rien d'utile\n", None),
])
def test_negotiated_group_parsing(monkeypatch, output, expected):
    monkeypatch.setattr(tls.shutil, "which", lambda name: "/usr/bin/openssl")
    monkeypatch.setattr(tls.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, output.encode(), b""))
    assert tls.negotiated_group("h.test", 443, 1) == expected


def test_negotiated_group_without_openssl_or_on_timeout(monkeypatch):
    monkeypatch.setattr(tls.shutil, "which", lambda name: None)
    assert tls.negotiated_group("h.test", 443, 1) is None
    monkeypatch.setattr(tls.shutil, "which", lambda name: "/usr/bin/openssl")

    def boom(*args, **kwargs):
        raise subprocess.TimeoutExpired("openssl", 1)

    monkeypatch.setattr(tls.subprocess, "run", boom)
    assert tls.negotiated_group("[::1]", 443, 1) is None


def test_openssl_command_never_receives_an_option_as_host(monkeypatch):
    seen = []
    monkeypatch.setattr(tls.shutil, "which", lambda name: "/usr/bin/openssl")
    monkeypatch.setattr(tls.subprocess, "run",
                        lambda command, **k: seen.append(command) or subprocess.CompletedProcess(command, 0, b"", b""))
    tls.negotiated_group("exemple.test", 8443, 1)
    assert seen[0][:4] == ["/usr/bin/openssl", "s_client", "-connect", "exemple.test:8443"]
    assert all(not part.startswith("-") or part in {"-connect", "-servername"} for part in seen[0][1:])


def test_inspect_reports_invalid_and_unreachable_targets():
    assert tls.inspect("-oProxy")[2] and tls.inspect("ftp://x")[2]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assets, _, errors = tls.inspect(f"127.0.0.1:{port}", timeout=1)
    assert assets == [] and "injoignable" in errors[0]


def test_plain_tcp_service_is_not_reported_as_tls():
    listener = silent_server(lambda c: c.sendall(b"SSH-2.0-test\r\n"))
    try:
        assets, _, errors = tls.inspect(f"127.0.0.1:{listener.getsockname()[1]}", timeout=1)
    finally:
        listener.close()
    assert [a for a in assets if a.kind == "certificate"] == []
    assert errors and not any(a.algorithm.startswith("TLSv") for a in assets)


def test_known_noisy_library_warnings_are_filtered_but_others_are_not():
    import warnings

    from cbomscan.analyzers.pki import silence_known_library_warnings

    with warnings.catch_warnings(record=True) as caught:
        silence_known_library_warnings()  # pytest restaure les filtres après la collecte
        warnings.warn("Diffie-Hellman over finite fields (FFDH) is deprecated", UserWarning, stacklevel=1)
        warnings.warn("Parsed a serial number which wasn't positive", UserWarning, stacklevel=1)
        warnings.warn("Attribute's length must be >= 2 and <= 2, but it was 8", UserWarning, stacklevel=1)
        warnings.warn("un avertissement qui doit rester visible", UserWarning, stacklevel=1)
    assert [str(w.message) for w in caught] == ["un avertissement qui doit rester visible"]
