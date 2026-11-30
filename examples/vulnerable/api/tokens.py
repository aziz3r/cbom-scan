"""Signature de jetons en ECDSA : sûre aujourd'hui, pas face au quantique."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def sign_and_verify(message: bytes) -> bytes:
    signing_key = ec.generate_private_key(ec.SECP256R1())
    signature = signing_key.sign(message, ec.ECDSA(hashes.SHA256()))
    signing_key.public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
    return signature
