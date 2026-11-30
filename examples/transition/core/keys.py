"""RSA-3072 : acceptable en transition, vulnérable au quantique."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def exchange_session_key(session_key: bytes) -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    wrapped = private_key.public_key().encrypt(session_key, OAEP)
    return private_key.decrypt(wrapped, OAEP)
