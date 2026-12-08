"""`cbom-scan --execute` : lancer les tests du projet et observer la cryptographie appelée.

Deux modes, à choisir explicitement :
- dans un conteneur Docker (`--sandbox IMAGE`) : aucun réseau, aucun dossier de la
  machine monté, utilisateur sans privilège, copie jetable du projet ;
- sur la machine (`--no-sandbox`) : le code a tous vos droits.

Le journal est écrit par le programme observé : du code hostile peut le falsifier.
C'est pourquoi une observation n'efface jamais une alerte bloquante.
"""

from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import merge, prepare, trace

DEFAULT_TIMEOUT = 900
DEFAULT_EXPLORE_SECONDS = 60
MAX_TARGETS = 200
EXPLORER = "python3 /cbom/tracer/hooks/_cbom_explore.py"
MAX_LOG_BYTES = 10_000_000
TRACER = Path(__file__).parent
NEVER_COPIED = {".git", "__pycache__", ".env"}
_INSIDE = ('mkdir -p /tmp/work /tmp/out && cp -R /cbom/project/. /tmp/work && cd /tmp/work && '
           'exec python3 /cbom/tracer/trace.py -o /tmp/out/runtime.json --root /tmp/work -- sh -c "$CBOM_COMMAND"')


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_ERROR_LINE = re.compile(r"^error\b|no such option|not found|denied|no matching", re.I)


class ExecutionError(RuntimeError):
    pass


@dataclass
class Observation:
    events: list[dict[str, Any]]
    exit_code: int
    problems: list[str] = field(default_factory=list)  # ce qui rend l'observation incomplète
    lines: dict[str, set[int]] | None = None  # lignes exécutées (Python)
    image: str | None = None  # image utilisée ; None sur la machine


def _excluded(path: Path) -> bool:
    if path.name in NEVER_COPIED or path.name.startswith(".env."):
        return True
    return path.is_dir() and (path / "pyvenv.cfg").is_file()  # environnement virtuel de la machine


def archive(target: Path) -> bytes:
    """Copie du projet et du traceur, lisible par un utilisateur sans privilège."""

    def add(bundle: tarfile.TarFile, source: Path, name: str) -> None:
        if source != target and _excluded(source):
            return
        try:
            item = bundle.gettarinfo(str(source), name)  # un lien symbolique reste un lien
            if item is None or not (item.isdir() or item.isfile() or item.issym()):
                return
            item.uid = item.gid = 0
            item.uname = item.gname = ""
            item.mode |= 0o555 if item.isdir() else 0o444
            if item.isfile():
                with source.open("rb") as handle:
                    bundle.addfile(item, handle)
                return
            bundle.addfile(item)
            if item.isdir():
                for child in sorted(source.iterdir()):
                    add(bundle, child, f"{name}/{child.name}")
        except OSError as error:
            raise ExecutionError(f"copie impossible de {source} : {error.strerror}") from error

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as bundle:
        root = tarfile.TarInfo("cbom")
        root.type, root.mode = tarfile.DIRTYPE, 0o755
        bundle.addfile(root)
        add(bundle, target, "cbom/project")
        add(bundle, TRACER / "trace.py", "cbom/tracer/trace.py")
        for hook in sorted((TRACER / "hooks").iterdir()):
            if hook.is_file():
                add(bundle, hook, f"cbom/tracer/hooks/{hook.name}")
    return buffer.getvalue()


def _docker(*arguments: str, data: bytes | None = None, timeout: int = 120) -> subprocess.CompletedProcess[bytes]:
    binary = shutil.which("docker")
    if binary is None:
        raise ExecutionError("Docker introuvable : installez-le, ou utilisez --no-sandbox pour du code de confiance")
    return subprocess.run([binary, *arguments], input=data, capture_output=True, timeout=timeout)  # noqa: S603


def _message(done: subprocess.CompletedProcess[bytes]) -> str:
    text = _ANSI.sub("", (done.stdout + b"\n" + done.stderr).decode("utf-8", "replace"))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    telling = [line for line in lines if _ERROR_LINE.search(line)]
    return (telling or lines)[-1][:300] if lines else f"code {done.returncode}"


def _tail(done: subprocess.CompletedProcess[bytes]) -> str:
    """Dernière ligne utile de la sortie des tests, pour expliquer un échec."""
    lines = done.stdout.decode("utf-8", "replace").strip().splitlines()
    return lines[-1][:200] if lines else _message(done)


def build_image(target: Path, timeout: int) -> str:
    """Image avec les dépendances du projet ; réutilisée tant qu'elles ne changent pas."""
    tag = prepare.image_tag(target)
    if _docker("image", "inspect", tag).returncode == 0:
        return tag
    try:
        built = _docker("build", "--quiet", "--tag", tag, "-",
                        data=prepare.context(target, archive(target)), timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise ExecutionError(f"préparation de l'image interrompue après {timeout} secondes") from error
    if built.returncode != 0:
        raise ExecutionError(f"préparation de l'image impossible : {_message(built)}")
    return tag


def in_sandbox(target: Path, command: str, image: str, timeout: int, output: Path,
               variables: dict[str, str] | None = None) -> tuple[int, str]:
    name = f"cbom-execute-{uuid.uuid4().hex[:12]}"
    if image.startswith("-"):
        raise ExecutionError(f"nom d'image invalide : {image}")
    created = _docker(
        "create", "--name", name, "--pull", "never", "--network", "none", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "2g",
        "--user", "65534:65534", "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
        "--env", "PYTHONPATH=/tmp/work:/tmp/work/src",  # les sources observées, pas la copie installée
        "--env", f"CBOM_COMMAND={command}",
        *[part for name, value in (variables or {}).items() for part in ("--env", f"{name}={value}")],
        "--entrypoint", "sh", image, "-c", _INSIDE)
    if created.returncode != 0:
        raise ExecutionError(f"conteneur impossible avec l'image « {image} » : {_message(created)}")
    try:
        copied = _docker("cp", "-", f"{name}:/", data=archive(target), timeout=300)
        if copied.returncode != 0:
            raise ExecutionError(f"copie dans le conteneur impossible : {_message(copied)}")
        try:
            done = _docker("start", "--attach", name, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            _docker("kill", name)
            raise ExecutionError(f"commande interrompue après {timeout} secondes") from error
        fetched = _docker("cp", f"{name}:/tmp/out/runtime.json", str(output))
        if fetched.returncode != 0:
            raise ExecutionError(
                f"aucune observation produite (l'image contient-elle python3 ?) : {_message(done)}")
        return done.returncode, "" if done.returncode == 0 else _tail(done)
    finally:
        _docker("rm", "--force", name)


def on_host(target: Path, command: str, timeout: int, output: Path) -> int:
    try:
        code = trace.run(["sh", "-c", command], target, output, cwd=target, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        raise ExecutionError(f"commande interrompue après {timeout} secondes") from error
    if not output.is_file():
        raise ExecutionError("la commande n'a pas pu être lancée")
    return code


def _inside_project(event: dict[str, Any], target: Path) -> bool:
    path = Path(event["path"])
    return event["line"] > 0 and not path.is_absolute() and ".." not in path.parts and (target / path).is_file()


def execute(target: Path, command: str | None = None, image: str | None = None, timeout: int = DEFAULT_TIMEOUT,
            host: bool = False, announce: Callable[[str], None] = lambda message: None) -> Observation:
    """Sans `command`, les tests sont détectés ; sans `image`, elle est préparée (hors `host`)."""
    target = target.resolve()
    if not target.is_dir():
        raise ExecutionError("l'exécution exige un dossier de projet")
    command = command if command is not None else prepare.detect_command(target)
    if command is None:
        raise ExecutionError("aucun test détecté : indiquez la commande avec --execute")
    if not command.strip():
        raise ExecutionError("la commande à exécuter est vide")
    if not host and image is None:
        if command == "npm test":
            raise ExecutionError("préparation automatique réservée à Python : indiquez --sandbox IMAGE")
        announce("Préparation de l'image des tests (le réseau est utilisé pour les dépendances)…")
        image = build_image(target, timeout)
    announce(f"Exécution de « {command} » " + ("sur cette machine…" if host else f"dans {image}, sans réseau…"))

    with tempfile.TemporaryDirectory(prefix="cbom-execute-") as temporary:
        output = Path(temporary) / "runtime.json"
        detail = ""
        if host:
            code = on_host(target, command, timeout, output)
        else:
            assert image is not None
            code, detail = in_sandbox(target, command, image, timeout, output)
        if output.stat().st_size > MAX_LOG_BYTES:
            raise ExecutionError("journal d'exécution anormalement volumineux")
        try:
            events = [e for e in merge.load(output) if _inside_project(e, target)]
            lines = merge.load_lines(output)
        except merge.RuntimeError_ as error:
            raise ExecutionError(str(error)) from error
    problems = []
    if code != 0:
        problems.append(f"la commande a échoué (code {code}) : observation partielle"
                        + (f" — {detail}" if detail else ""))
    if not events:
        problems.append("aucun usage cryptographique observé pendant l'exécution")
    return Observation(events, code, problems, lines, None if host else image)


def explore(target: Path, wanted: list[tuple[str, int]], image: str, seconds: int) -> Observation:
    """Appeler avec des valeurs inventées les fonctions non parcourues. Toujours dans le conteneur."""
    target = target.resolve()
    chosen = sorted({(path, line) for path, line in wanted if path.endswith(".py")})[:MAX_TARGETS]
    variables = {"CBOM_TARGETS": json.dumps(chosen), "CBOM_EXPLORE_SECONDS": str(seconds)}
    with tempfile.TemporaryDirectory(prefix="cbom-explore-") as temporary:
        output = Path(temporary) / "runtime.json"
        code, _ = in_sandbox(target, EXPLORER, image, seconds + 60, output, variables)
        if output.stat().st_size > MAX_LOG_BYTES:
            raise ExecutionError("journal d'exploration anormalement volumineux")
        try:
            events = [e for e in merge.load(output) if _inside_project(e, target)]
            lines = merge.load_lines(output)
        except merge.RuntimeError_ as error:
            raise ExecutionError(str(error)) from error
    return Observation(events, code, [], lines, image)
