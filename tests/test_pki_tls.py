"""Certificats, clés et inspection TLS d'un serveur local."""

import json
import socket
import ssl
import threading

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

from cbomscan.analyzers import tls
from cbomscan.reporters import cbom, html, markdown, sarif
from cbomscan.reporters.common import result_dict
from cbomscan.scanner import scan
from conftest import make_certificate, pem_certificate, pem_private_key


def rules(result):
    return sorted(f.rule_id for f in result.findings)


def test_certificates_and_keys(write, tmp_path, rsa_1024):
    _, weak = make_certificate(rsa_1024)
    _, expired = make_certificate(days=-1)
    _, soon = make_certificate(days=10)
    _, modern = make_certificate()
    write("p/weak.pem", pem_certificate(weak))
    write("p/expired.crt", pem_certificate(expired))
    write("p/soon.cer", soon.public_bytes(serialization.Encoding.DER))
    write("p/modern.pem", pem_certificate(modern))
    result = scan(tmp_path / "p")
    assert rules(result) == ["CR005", "CR014", "CR015", "PQ002"]
    cbom.validate(cbom.render(result))


def test_private_key_content_never_leaves_the_scanner(write, tmp_path):
    keys = [rsa.generate_private_key(public_exponent=65537, key_size=2048),
            ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate(),
            mldsa.MLDSA65PrivateKey.generate()]
    pems = [pem_private_key(k) for k in keys]
    pems.append(pem_private_key(keys[1], password=b"motdepasse-de-test"))
    for index, pem in enumerate(pems):
        write(f"p/key{index}.key", pem)
    result = scan(tmp_path / "p")
    assert rules(result) == ["CR016"] * 5
    assert {f.asset.algorithm for f in result.findings} == {"RSA", "EC", "Ed25519", "ML-DSA-65", "unknown"}

    outputs = [cbom.render(result), sarif.render(result), markdown.render(result),
               json.dumps(result_dict(result)), html.render([html.scenario("x", result, "cmd")]),
               repr(result.findings)]
    secret_lines = [line.decode() for pem in pems for line in pem.splitlines()
                    if len(line) > 30 and b"-----" not in line]
    assert secret_lines
    for output in outputs:
        assert not any(line in output for line in secret_lines)


def test_corrupted_pem_is_reported(write, tmp_path):
    write("p/bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert any("illisible" in n for n in scan(tmp_path / "p").coverage.notes)


@pytest.mark.parametrize("value, expected", [
    ("example.test", ("example.test", 443)),
    ("localhost:8443", ("localhost", 8443)),
    ("https://example.test:444/chemin", ("example.test", 444)),
    ("[::1]:8443", ("::1", 8443)),
])
def test_parse_target(value, expected):
    assert tls.parse_target(value) == expected


@pytest.mark.parametrize("value", ["-oProxy", "ftp://x", "a b", "host:99999", "", "x;rm -rf"])
def test_parse_target_rejects_garbage(value):
    with pytest.raises(ValueError):
        tls.parse_target(value)


@pytest.fixture
def tls_server(tmp_path):
    key, certificate = make_certificate()
    (tmp_path / "server.crt").write_bytes(pem_certificate(certificate))
    (tmp_path / "server.key").write_bytes(pem_private_key(key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    listener = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def handle(connection):
        try:
            with context.wrap_socket(connection, server_side=True) as secured:
                secured.settimeout(2)
                secured.recv(100)
        except (OSError, ssl.SSLError):
            pass

    def serve():
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            connection.settimeout(3)
            threading.Thread(target=handle, args=(connection,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield f"127.0.0.1:{listener.getsockname()[1]}"
    stop.set()
    listener.close()


def test_tls_inspection_of_local_server(tls_server):
    result = scan(None, tls_targets=[tls_server])
    versions = {f.asset.algorithm for f in result.findings if f.asset.algorithm.startswith("TLSv")}
    assert versions == {"TLSv1.2", "TLSv1.3"}
    assert any(f.asset.kind == "certificate" for f in result.findings)
    assert any("non approuvé" in n for n in result.coverage.notes)
    tls12 = next(f for f in result.findings if f.asset.algorithm == "TLSv1.2")
    assert "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" in tls12.asset.extra["accepted_suites"]
    assert result.coverage.network_errors == []
    keys = [(f.asset.algorithm, f.asset.key_size, f.asset.mode, f.asset.usage, f.asset.kind)
            for f in result.findings]
    assert len(keys) == len(set(keys)), "une faiblesse ne doit apparaître qu'une fois"
    cbom.validate(cbom.render(result))


def _fake_legacy_server(version: int, suite: int):
    """Répond un ServerHello minimal pour exactement une version."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                hello = connection.recv(4096)
                if len(hello) > 11 and int.from_bytes(hello[9:11], "big") == version:
                    body = version.to_bytes(2, "big") + b"\x00" * 32 + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
                    message = b"\x02" + len(body).to_bytes(3, "big") + body
                    connection.sendall(b"\x16" + version.to_bytes(2, "big") + len(message).to_bytes(2, "big") + message)
                else:
                    connection.sendall(b"\x15\x03\x01\x00\x02\x02\x46")

    threading.Thread(target=serve, daemon=True).start()
    return listener


@pytest.mark.parametrize("version", [tls.SSL3, tls.TLS10, tls.TLS11])
def test_legacy_probe(version):
    listener = _fake_legacy_server(version, 0x002F)
    port = listener.getsockname()[1]
    try:
        assert tls.probe("127.0.0.1", port, version, list(tls.SUITES), 2) == 0x002F
        other = tls.TLS11 if version != tls.TLS11 else tls.TLS10
        assert tls.probe("127.0.0.1", port, other, list(tls.SUITES), 2) is None
    finally:
        listener.close()


def test_unreachable_target_is_an_error_not_a_success():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    result = scan(None, tls_targets=[f"127.0.0.1:{port}"])
    assert result.findings == [] and result.coverage.network_errors
