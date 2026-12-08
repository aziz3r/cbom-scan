#!/usr/bin/env python3
"""Exécute pour de vrai les scénarios illustrés dans le rapport.

Chaque scénario est lancé dans un dossier temporaire ; sa sortie est convertie en
HTML pour être photographiée par captures.mjs.

    python scripts/rapport/scenarios.py scenarios.json
"""

import datetime as dt
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "media"))
from terminal import html_line  # noqa: E402

BIN = Path(sys.executable).parent
TEMPORARY = re.compile(r"(?:/private)?/var/folders/\S*/([\w.-]+)")
WIDTH = "108"


def run(arguments: list[str], cwd: Path, extra: dict[str, str] | None = None) -> str:
    environment = {**os.environ, "COLUMNS": WIDTH, "FORCE_COLOR": "1", "PATH": f"{BIN}:{os.environ['PATH']}"}
    environment.pop("PYTHONPATH", None)
    environment.update(extra or {})
    done = subprocess.run(arguments, cwd=cwd, env=environment, capture_output=True, text=True, timeout=600,
                          check=False)
    text = (done.stderr + done.stdout).rstrip()
    # Aucun chemin de la machine dans les images.
    for private in (str(cwd.resolve()), str(cwd), str(ROOT), str(Path.home())):
        text = text.replace(private, ".")
    text = TEMPORARY.sub(r"/tmp/…/\1", text)
    # L'interpréteur de l'environnement virtuel s'affiche comme « python ».
    return text.replace("'./.venv/bin/python'", "python").replace("./.venv/bin/python", "python")


def scene(steps: list[tuple[str, str]]) -> list[str]:
    """steps : [(commande affichée, sortie)]"""
    lines: list[str] = []
    for shown, output in steps:
        lines.append(f'<span style="color:#3fb950;font-weight:700">$ </span>{shown}')
        lines += [html_line(line) for line in output.split("\n")]
        lines.append("")
    return lines[:-1]


def scan(*arguments: str) -> list[str]:
    return [str(BIN / "cbom-scan"), *arguments]


def write(folder: Path, name: str, content: str) -> None:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def git(folder: Path, *arguments: str) -> str:
    command = ["git", "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", *arguments]
    return subprocess.run(command, cwd=folder, capture_output=True, text=True, check=True).stdout.strip()


# scénarios ------------------------------------------------------------------
def aide(work: Path) -> list[str]:
    return scene([("cbom-scan --help", run(scan("--help"), work))])


def exemples(name: str, *options: str):
    def build(work: Path) -> list[str]:
        shutil.copytree(ROOT / "examples" / name, work / name)
        arguments = [name, "--static-only", "--no-cbom", "--no-config", *options]
        shown = " ".join(["cbom-scan", name, "--static-only", *options])
        return scene([(shown, run(scan(*arguments), work))])
    return build


def contenus(work: Path) -> list[str]:
    write(work, "infra/deploiement.sh", "#!/bin/sh\ncurl -sk https://depot.exemple.fr/paquet.tar -o p.tar\n"
          "md5sum p.tar\nopenssl genrsa -out cle.pem 1024\n")
    write(work, "infra/Dockerfile", "FROM debian\nRUN wget --no-check-certificate https://exemple.fr/outil\n")
    write(work, "base/schema.sql", "UPDATE comptes SET empreinte = MD5(mot_de_passe);\n"
          "SELECT HASHBYTES('SHA1', donnees) FROM journal;\n")
    write(work, "service/main.go", "package main\nimport \"crypto/des\"\nfunc f(k []byte) { des.NewCipher(k) }\n")
    return scene([("cbom-scan . --static-only", run(scan(".", "--static-only", "--no-cbom"), work))])


def baseline(work: Path) -> list[str]:
    write(work, "app/ancien.py", "import hashlib\nhashlib.md5(b'code existant')\n")
    first = run(scan("app", "--static-only", "--no-cbom", "--write-baseline", "dette.json", "--hide-ok"), work)
    write(work, "app/nouveau.py", "from cryptography.hazmat.primitives.asymmetric import rsa\n"
          "rsa.generate_private_key(65537, 1024)\n")
    second = run(scan("app", "--static-only", "--no-cbom", "--baseline", "dette.json", "--hide-ok"), work)
    return scene([("cbom-scan app --static-only --write-baseline dette.json", first),
                  ("cbom-scan app --static-only --baseline dette.json", second)])


def exception(work: Path) -> list[str]:
    write(work, "app/cache.py", "import hashlib\n\n# cbom-scan: ignore[CR001] reason=\"clé de cache, aucune propriété "
          "de sécurité\" until=2027-06-30\ncle = hashlib.md5(b'page').hexdigest()\n")
    return scene([("cat app/cache.py", (work / "app/cache.py").read_text().rstrip()),
                  ("cbom-scan app --static-only", run(scan("app", "--static-only", "--no-cbom"), work))])


def pull_request(work: Path) -> list[str]:
    repo = work / "depot"
    write(repo, "auth.py", "import hashlib\n\ndef empreinte(x):\n    return hashlib.sha256(x).hexdigest()\n")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    base = git(repo, "rev-parse", "HEAD")
    write(repo, "auth.py", "import hashlib\n\ndef empreinte(x):\n    return hashlib.md5(x).hexdigest()\n")
    git(repo, "commit", "-qam", "passer en md5")
    output = run(["bash", str(ROOT / "scripts" / "ci_gate.sh")], repo,
                 {"BASE_SHA": base, "REPORT_DIR": str(work / "rapports"), "EXECUTE": "false"})
    comment = (work / "rapports" / "comment.md").read_text(encoding="utf-8")
    (work / "commentaire.md").write_text(comment, encoding="utf-8")
    return scene([("BASE_SHA=… bash scripts/ci_gate.sh", output)])


def apprentissage(work: Path) -> list[str]:
    write(work, "site-packages/coffre/__init__.py",
          "import hashlib\n\ndef proteger(secret):\n    return hashlib.md5(secret).hexdigest()\n")
    write(work, "projet/app.py", "from coffre import proteger\n\n\ndef enregistrer(mot):\n    return proteger(mot)\n\n\n"
          "enregistrer(b'x')\n")
    libraries = {"PYTHONPATH": str(work / "site-packages")}
    first = run(scan("projet", "--static-only", "--no-cbom"), work)
    second = run(scan("projet", "--execute", f"{shlex.quote(sys.executable)} app.py", "--no-sandbox", "--no-cbom"),
                 work, libraries)
    learned = (work / "projet" / "cbom-learned.yml").read_text().rstrip()
    third = run(scan("projet", "--static-only", "--no-cbom"), work)
    return scene([("cbom-scan projet --static-only        # la bibliothèque « coffre » est inconnue", first),
                  ("cbom-scan projet --execute \"python app.py\" --no-sandbox", second),
                  ("cat projet/cbom-learned.yml", learned),
                  ("cbom-scan projet --static-only        # sans rien exécuter", third)])


def serveur_tls(work: Path) -> list[str]:
    """Un serveur TLS local, avec un certificat auto-signé proche de l'expiration."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=300))
                   .not_valid_after(now + dt.timedelta(days=12))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
                   .sign(key, hashes.SHA256()))
    pem = work / "serveur.pem"
    pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve() -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(client, server_side=True) as secured:
                    secured.settimeout(2)
                    secured.recv(1)
            except (OSError, ssl.SSLError):
                client.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        output = run(scan("--tls", f"localhost:{port}", "--no-cbom"), work)
    finally:
        listener.close()
    return scene([("cbom-scan --tls localhost:8443", output.replace(str(port), "8443"))])


SCENARIOS = {
    "aide": aide,
    "transition": exemples("transition"),
    "pqc": exemples("pqc"),
    "strict": exemples("transition", "--strict-pqc", "--hide-ok"),
    "contenus": contenus,
    "baseline": baseline,
    "exception": exception,
    "pull-request": pull_request,
    "apprentissage": apprentissage,
    "tls": serveur_tls,
}


def main() -> None:
    scenes: dict[str, object] = {}
    for name, build in SCENARIOS.items():
        with tempfile.TemporaryDirectory(prefix="cbom-rapport-") as temporary:
            work = Path(temporary).resolve()
            scenes[name] = build(work)
            if name == "apprentissage":
                lines = scenes[name]
                cut = next(i for i, line in enumerate(lines) if "cat projet/cbom-learned.yml" in line)
                scenes[name], scenes["apprentissage-suite"] = lines[:cut - 1], lines[cut:]
            if name == "pull-request":
                scenes["commentaire"] = (work / "commentaire.md").read_text(encoding="utf-8")
        print(f"scénario « {name} » exécuté")
    Path(sys.argv[1]).write_text(json.dumps(scenes), encoding="utf-8")


if __name__ == "__main__":
    main()
