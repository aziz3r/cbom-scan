"""Programmes compilés : recherche de symboles et de tables de constantes connus.

C'est un indice, pas une analyse : un symbole présent n'est pas forcément appelé, et
un programme dépouillé ou obscurci ne montre rien.
"""

from __future__ import annotations

from ..models import Asset

MAGIC = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
         b"\xca\xfe\xba\xbe", b"\x00asm")
MAX_BYTES = 30_000_000

SYMBOLS = {
    "MD5": (b"MD5_Init", b"EVP_md5", b"CC_MD5"),
    "MD4": (b"MD4_Init", b"EVP_md4"),
    "SHA-1": (b"SHA1_Init", b"EVP_sha1", b"CC_SHA1"),
    "DES": (b"DES_ecb_encrypt", b"DES_set_key", b"EVP_des_cbc", b"EVP_des_ecb"),
    "3DES": (b"DES_ede3_cbc_encrypt", b"EVP_des_ede3_cbc"),
    "RC4": (b"RC4_set_key", b"EVP_rc4"),
    "RSA": (b"RSA_generate_key", b"RSA_generate_key_ex", b"RSA_public_encrypt", b"RSA_private_encrypt"),
    "ECDSA": (b"ECDSA_sign", b"ECDSA_do_sign"),
}
# Débuts de tables, caractéristiques d'une implémentation incluse dans le programme.
CONSTANTS = {
    "AES": bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"),  # S-box
    "MD5": bytes.fromhex("78a46ad756b7c7e8db702024eecebdc1"),  # premières constantes, petit-boutiste
}


def is_binary(head: bytes) -> bool:
    return head.startswith(MAGIC)


def find(data: bytes, path: str) -> list[Asset]:
    found: dict[str, str] = {}
    for algorithm, names in SYMBOLS.items():
        for name in names:
            # Un symbole entier : précédé et suivi d'un octet nul (ou « _ » sous macOS).
            if b"\0" + name + b"\0" in data or b"\0_" + name + b"\0" in data:
                found[algorithm] = f"symbole {name.decode()}"
                break
    for algorithm, constant in CONSTANTS.items():
        if algorithm not in found and constant in data:
            found[algorithm] = "table de constantes"
    return [Asset(algorithm=algorithm, path=path, line=0, symbol=f"programme compilé : {detail}", source="file",
                  confidence="low", flags={"binary-signature"}, context=f"binary:{algorithm}:{detail}")
            for algorithm, detail in found.items()]
