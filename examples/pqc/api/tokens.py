"""Signature post-quantique ML-DSA-65 (FIPS 204).

Pendant la transition, une signature hybride est recommandée par l'ANSSI. Cette
démo reste volontairement simple.
"""

from cryptography.hazmat.primitives.asymmetric import mldsa


def sign_and_verify(message: bytes) -> bytes:
    signing_key = mldsa.MLDSA65PrivateKey.generate()
    signature = signing_key.sign(message)
    signing_key.public_key().verify(signature, message)
    return signature
