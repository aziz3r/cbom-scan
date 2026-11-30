"""Le code des démonstrations doit réellement fonctionner."""

import importlib.util

import pytest

from conftest import EXAMPLES


def load(path):
    spec = importlib.util.spec_from_file_location(f"demo_{path.parts[-3]}_{path.stem}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("variant", ["vulnerable", "transition", "pqc"])
def test_demo_runs(variant):
    if variant != "vulnerable":
        pytest.importorskip("argon2")
    base = EXAMPLES / variant
    passwords = load(base / "auth" / "hash.py")
    stored = passwords.hash_password("test-only-passphrase")
    assert passwords.verify_password("test-only-passphrase", stored)
    assert not passwords.verify_password("autre", stored)
    assert load(base / "data" / "vault.py").round_trip(b"donnee") == b"donnee"
    assert load(base / "api" / "tokens.py").sign_and_verify(b"message")
    keys = load(base / "core" / "keys.py")
    if variant == "pqc":
        sender, receiver = keys.exchange_session_key()
        assert sender == receiver and len(sender) == 32
    elif variant == "transition":
        assert keys.exchange_session_key(b"k" * 32) == b"k" * 32
    else:
        try:  # certaines bibliothèques refusent désormais RSA-1024
            assert keys.exchange_session_key(b"k" * 32) == b"k" * 32
        except ValueError:
            pytest.skip("RSA-1024 refusé par la bibliothèque installée")
