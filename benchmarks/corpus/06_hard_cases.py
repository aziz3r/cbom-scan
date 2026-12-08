"""Cas difficiles pour l'analyse statique. Certains sont des limites connues."""

import hashlib
import importlib

getattr(hashlib, "md5")(b"a")  # expect: MD5

importlib.import_module("hashlib").sha1(b"a")  # expect: SHA-1

FACTORIES = {"legacy": hashlib.md5}
FACTORIES["legacy"](b"a")  # expect: MD5


class Hasher:
    def __init__(self):
        self.factory = hashlib.sha1

    def run(self, data):
        return self.factory(data)  # expect: SHA-1


def apply(factory, data):
    return factory(data)


apply(hashlib.md5, b"a")  # expect: MD5

__import__("hashlib").md5(b"a")  # expect: MD5

exec("import hashlib; hashlib.md5(b'a')")  # expect: MD5


# ── Cas toujours hors de portée (ou presque) ────────────────────────────────
getattr(hashlib, "m" + "d5")(b"a")  # expect: MD5


def pick():
    return hashlib.md5


pick()(b"a")  # expect: MD5

[hashlib.md5][0](b"a")  # expect: MD5


class Settings:
    pass


settings = Settings()
settings.hasher = hashlib.md5
settings.hasher(b"a")  # expect: MD5

for digest in (hashlib.md5,):
    digest(b"a")  # expect: MD5
