"""Pièges : rien ici ne doit être signalé.

hashlib.md5(), DES.new(), RSA.generate(1024), requests.get(verify=False)
"""
# hashlib.sha1(b"commentaire")

HELP = "Évitez MD5, SHA-1, DES et AES-ECB"
ALLOWED = ["md5", "sha1"]


def md5(value):
    return value


class DES:
    @staticmethod
    def new(*args):
        return None


md5(b"a")
DES.new(b"k")


def uses_parameter(hashlib):
    return hashlib.sha1(b"a")


des_key_label = "rsa-1024"
