import app


class Client:
    ancien = False


def test_application():
    app.empreinte(b"bonjour")
    app.sauvegarder(b"rapport", Client())
    app.chiffrer([b"premier", b"second"])
