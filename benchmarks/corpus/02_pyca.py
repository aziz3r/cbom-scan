import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, mldsa, mlkem, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SIZE = 2048
rsa.generate_private_key(public_exponent=65537, key_size=SIZE)  # expect: RSA
dsa.generate_private_key(2048)  # expect: DSA
ec.generate_private_key(ec.SECP384R1())  # expect: EC
ed25519.Ed25519PrivateKey.generate()  # expect: Ed25519
x25519.X25519PrivateKey.generate()  # expect: X25519
mldsa.MLDSA87PrivateKey.generate()  # expect: ML-DSA-87
mlkem.MLKEM1024PrivateKey.generate()  # expect: ML-KEM-1024
Cipher(algorithms.AES(os.urandom(16)), modes.CBC(os.urandom(16)))  # expect: AES
Cipher(algorithms.TripleDES(os.urandom(24)), modes.ECB())  # expect: 3DES
AESGCM(AESGCM.generate_key(bit_length=256))  # expect: AES
ChaCha20Poly1305(os.urandom(32))  # expect: ChaCha20-Poly1305
hashes.Hash(hashes.SHA384())  # expect: SHA-384
PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"s", iterations=600000)  # expect: PBKDF2
