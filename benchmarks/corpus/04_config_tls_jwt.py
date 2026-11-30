import random
import ssl

import jwt
import requests

requests.get("https://example.test", verify=False)  # expect: TLS-unverified
context = ssl.create_default_context()
context.check_hostname = False  # expect: TLS-unverified
context.verify_mode = ssl.CERT_NONE  # expect: TLS-unverified
ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)  # expect: TLSv1.1
jwt.encode({}, "k", algorithm="HS512")  # expect: HMAC-SHA-512
jwt.encode({}, "k", algorithm="RS256")  # expect: RSA
jwt.decode("t", options={"verify_signature": False})  # expect: JWT-unverified


def new_session_token():
    return "".join(random.choice("abcdef") for _ in range(16))  # expect: insecure-random


def shuffle_deck(cards):
    random.shuffle(cards)
    return cards
