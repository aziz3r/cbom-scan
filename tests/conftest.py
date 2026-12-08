import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from cbomscan.analyzers.python_analyzer import PythonAnalyzer
from cbomscan.config import Config
from cbomscan.policy import evaluate

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


@pytest.fixture(autouse=True)
def static_by_default(monkeypatch):
    """Les tests n'exécutent un projet que lorsqu'ils le demandent."""
    monkeypatch.setenv("CBOM_STATIC_ONLY", "1")


@pytest.fixture
def analyze():
    """Code source -> liste de jugements."""

    def run(code: str, config: Config | None = None, strict: bool = False):
        assets, _ = PythonAnalyzer().analyze(code.encode(), "app.py")
        return [evaluate(a, config or Config(), strict) for a in assets]

    return run


@pytest.fixture
def write(tmp_path):
    def create(name: str, content: str | bytes) -> Path:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    return create


def make_certificate(key=None, days: int = 365, subject="localhost", issuer=None, signer=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer or subject)])
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=400))
        .not_valid_after(now + dt.timedelta(days=days))
        .sign(signer or key, hashes.SHA256())
    )
    return key, certificate


def pem_certificate(certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def pem_private_key(key, password: bytes | None = None) -> bytes:
    protection = (serialization.BestAvailableEncryption(password) if password
                  else serialization.NoEncryption())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection)


@pytest.fixture(scope="session")
def rsa_1024():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
