import hashlib
import hashlib as hl
import hmac
from hashlib import sha1 as legacy_digest

hashlib.md5(b"a")  # expect: MD5
hl.sha256(b"a")  # expect: SHA-256
legacy_digest(b"a")  # expect: SHA-1
hashlib.new("sha512", b"a")  # expect: SHA-512
hashlib.sha3_256(b"a")  # expect: SHA3-256
hmac.new(b"k", b"m", hashlib.sha1)  # expect: HMAC-SHA-1
hmac.new(b"k", b"m", "sha256")  # expect: HMAC-SHA-256
hashlib.blake2b(b"a")  # expect: BLAKE2b
hashlib.pbkdf2_hmac("sha256", b"p", b"s", 100)  # expect: PBKDF2
hashlib.scrypt(b"p", salt=b"s", n=2, r=8, p=1)  # expect: scrypt
