"""Des problèmes que la lecture seule ne voit pas tous."""

import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALGORITHME = os.environ.get("EMPREINTE", "md5")


def empreinte(donnees):
    return hashlib.new(ALGORITHME, donnees).hexdigest()  # choisi par un réglage


def sauvegarder(fichier, client):
    if client.ancien:  # aucun test ne passe par ici
        return hashlib.sha1(fichier).hexdigest()
    return hashlib.sha256(fichier).hexdigest()


def chiffrer(messages):
    coffre = AESGCM(b"0123456789abcdef0123456789abcdef")  # clé écrite en dur
    nonce = b"nonce-fixe-!"
    return [coffre.encrypt(nonce, message, None) for message in messages]
