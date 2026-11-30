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
    return factory(data)  # expect: MD5


apply(hashlib.md5, b"a")

__import__("hashlib").md5(b"a")  # expect: MD5

exec("import hashlib; hashlib.md5(b'a')")  # expect: MD5
