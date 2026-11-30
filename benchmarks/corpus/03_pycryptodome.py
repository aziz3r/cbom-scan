from Crypto.Cipher import AES, ARC4, DES, DES3, Blowfish
from Crypto.Hash import MD5, SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Random import get_random_bytes

AES.new(get_random_bytes(32), AES.MODE_GCM)  # expect: AES
DES.new(b"8bytekey", DES.MODE_ECB)  # expect: DES
DES3.new(get_random_bytes(24), DES3.MODE_CBC)  # expect: 3DES
ARC4.new(b"0123456789abcdef")  # expect: RC4
Blowfish.new(b"0123456789abcdef", Blowfish.MODE_CBC)  # expect: Blowfish
MD5.new(b"a")  # expect: MD5
SHA256.new(b"a")  # expect: SHA-256
RSA.generate(4096)  # expect: RSA
ECC.generate(curve="P-256")  # expect: EC
