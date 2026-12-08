"""Interface web locale (`cbom-scan --serve DOSSIER`).

Ce serveur lit des fichiers du poste. Ses protections :
- écoute sur 127.0.0.1 uniquement ;
- en-tête Host vérifié (contre le « DNS rebinding ») ;
- jeton aléatoire exigé sur l'API, et Origin vérifié (contre les requêtes
  envoyées par un autre site) ;
- lecture limitée au dossier racine choisi au lancement, liens symboliques
  résolus avant contrôle ;
- aucune inspection réseau et aucune écriture sur le disque.

Il est prévu pour un seul utilisateur sur son poste. Tout programme local peut
s'y connecter : ne l'exposez jamais sur un réseau.
"""

from __future__ import annotations

import hmac
import json
import secrets
import shlex
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, parse_qs, urlsplit

from .config import CONFIG_NAME, Config, ConfigError, load_config
from .discovery import iter_files
from .models import Coverage
from .reporters import cbom, html, sarif
from .scanner import SKIPPED_DIRS, ScanError, scan

HOST = "127.0.0.1"
MAX_BODY = 10_000
MAX_ENTRIES = 500
MAX_FILES = 20_000

_CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class RequestError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status


def resolve_inside(root: Path, relative: str) -> Path:
    """Chemin réel, garanti à l'intérieur de `root`."""
    if not isinstance(relative, str) or "\x00" in relative:
        raise RequestError(HTTPStatus.BAD_REQUEST, "chemin invalide")
    try:
        candidate = (root / relative).resolve(strict=True)
    except (OSError, RuntimeError):
        raise RequestError(HTTPStatus.NOT_FOUND, "chemin introuvable") from None
    if candidate != root and root not in candidate.parents:
        raise RequestError(HTTPStatus.FORBIDDEN, "chemin hors du dossier autorisé")
    return candidate


def list_directory(root: Path, relative: str) -> dict[str, Any]:
    directory = resolve_inside(root, relative)
    if not directory.is_dir():
        raise RequestError(HTTPStatus.BAD_REQUEST, "ce chemin n'est pas un dossier")
    try:
        names = sorted(
            (e.name for e in directory.iterdir()
             if not e.is_symlink() and e.is_dir()
             and not e.name.startswith(".") and e.name not in SKIPPED_DIRS),
            key=str.lower)
    except OSError as error:
        raise RequestError(HTTPStatus.FORBIDDEN, f"dossier illisible : {error.strerror}") from None
    current = directory.relative_to(root).as_posix()
    return {"path": "" if current == "." else current, "folders": names[:MAX_ENTRIES],
            "truncated": len(names) > MAX_ENTRIES}


def run_scan(root: Path, relative: str, strict_pqc: bool) -> dict[str, Any]:
    target = resolve_inside(root, relative)
    try:
        config = Config()
        candidate = target / CONFIG_NAME
        if target.is_dir() and candidate.is_file() and not candidate.is_symlink():
            config = load_config(candidate)
        for index, _ in enumerate(iter_files(target, config.exclude, Coverage())):
            if index >= MAX_FILES:
                raise RequestError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                                   f"plus de {MAX_FILES} fichiers : choisir un sous-dossier")
        result = scan(target, config=config, strict_pqc=strict_pqc,
                      # Une page web ne doit jamais pouvoir déclencher une exécution.
                      runtime_problems=["code lu seulement : l'interface web n'exécute rien"])
        cbom_text = cbom.render(result)
    except (ConfigError, ScanError, cbom.CbomValidationError) as error:
        raise RequestError(HTTPStatus.UNPROCESSABLE_ENTITY, str(error)) from None
    shown = target.relative_to(root).as_posix()
    result.target = target.name if shown == "." else shown
    # Chemin relatif : la page (et ses captures) ne révèle pas l'arborescence de la machine.
    command = ["cbom-scan", result.target, "--static-only"] + (["--strict-pqc"] if strict_pqc else [])
    payload = html.scenario(result.target, result, shlex.join(command), cbom_text)
    payload["sarif"] = sarif.render(result)
    return payload


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, root: Path, port: int):
        self.root = root.resolve(strict=True)
        self.token = secrets.token_urlsafe(32)
        super().__init__((HOST, port), Handler)
        self.allowed_hosts = {f"{HOST}:{self.server_port}", f"localhost:{self.server_port}"}

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.server_port}/"


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "cbom-scan"
    sys_version = ""
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:  # pas de chemins personnels dans les journaux
        pass

    def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, data: dict[str, Any]) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _check_host(self) -> None:
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            raise RequestError(HTTPStatus.FORBIDDEN, "en-tête Host refusé")

    def _check_api(self) -> None:
        supplied = self.headers.get("X-CBOM-Token", "")
        if not hmac.compare_digest(supplied.encode(), self.server.token.encode()):
            raise RequestError(HTTPStatus.FORBIDDEN, "jeton absent ou invalide : recharger la page")
        origin = self.headers.get("Origin")
        if origin is not None and origin.removeprefix("http://") not in self.server.allowed_hosts:
            raise RequestError(HTTPStatus.FORBIDDEN, "origine refusée")

    def _handle(self, action: Callable[[SplitResult], None]) -> None:
        try:
            self._check_host()
            action(urlsplit(self.path))
        except RequestError as error:
            self._json(error.status, {"error": str(error)})
        except Exception as error:  # jamais de trace Python envoyée au navigateur
            self._json(HTTPStatus.INTERNAL_SERVER_ERROR,
                       {"error": f"erreur interne : {type(error).__name__}"})

    def do_GET(self) -> None:
        self._handle(self._get)

    def do_POST(self) -> None:
        self._handle(self._post)

    def _get(self, url: SplitResult) -> None:
        if url.path == "/":
            page = html.render([], server={"token": self.server.token,
                                           "root": self.server.root.name or "/"})
            self._send(HTTPStatus.OK, page.encode(), "text/html")
        elif url.path == "/api/folders":
            self._check_api()
            path = parse_qs(url.query).get("path", [""])[0]
            self._json(HTTPStatus.OK, list_directory(self.server.root, path))
        else:
            raise RequestError(HTTPStatus.NOT_FOUND, "page inconnue")

    def _post(self, url: SplitResult) -> None:
        if url.path != "/api/scan":
            raise RequestError(HTTPStatus.NOT_FOUND, "page inconnue")
        self._check_api()
        if self.headers.get_content_type() != "application/json":
            raise RequestError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "JSON attendu")
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length))
            path, strict = body["path"], body.get("strict_pqc", False)
            if not isinstance(strict, bool):
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError):
            raise RequestError(HTTPStatus.BAD_REQUEST, "requête invalide") from None
        self._json(HTTPStatus.OK, run_scan(self.server.root, path, strict))


def serve(root: Path, port: int) -> None:
    with Server(root, port) as server:
        print(f"Interface cbom-scan : {server.url}", flush=True)
        print(f"Dossier consultable : {server.root}", flush=True)
        print("Ctrl+C pour arrêter.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nArrêt.")
