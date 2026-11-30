"""Chiffrement authentifié des données au repos."""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def round_trip(plaintext: bytes) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    cipher = AESGCM(key)
    nonce = os.urandom(12)
    return cipher.decrypt(nonce, cipher.encrypt(nonce, plaintext, None), None)
