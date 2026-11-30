"""Échange hybride X25519 + ML-KEM-768.

Illustration : en production, préférer un protocole normalisé (TLS 1.3 avec le
groupe X25519MLKEM768) à un combineur écrit à la main.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _combine(pq_secret: bytes, classical_secret: bytes, transcript: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"demo-hybrid-v1" + transcript).derive(pq_secret + classical_secret)


def exchange_session_key() -> tuple[bytes, bytes]:
    recipient_x25519 = x25519.X25519PrivateKey.generate()
    recipient_mlkem = mlkem.MLKEM768PrivateKey.generate()

    # Émetteur
    ephemeral = x25519.X25519PrivateKey.generate()
    pq_secret, ciphertext = recipient_mlkem.public_key().encapsulate()
    transcript = ciphertext + ephemeral.public_key().public_bytes_raw()
    sender = _combine(pq_secret, ephemeral.exchange(recipient_x25519.public_key()), transcript)

    # Destinataire
    receiver = _combine(
        recipient_mlkem.decapsulate(ciphertext),
        recipient_x25519.exchange(ephemeral.public_key()),
        transcript,
    )
    return sender, receiver
