"""`cbom-trace -- commande` : exécuter vos tests et relever la cryptographie appelée.

ATTENTION : contrairement à `cbom-scan`, cette commande EXÉCUTE du code. Réservez-la
à du code de confiance, jamais à la Pull Request d'un inconnu avec des secrets
disponibles.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HOOKS = Path(__file__).parent / "hooks"
JFR_EVENTS = ("jdk.SecurityProviderService", "jdk.TLSHandshake")
FORMAT = 1
MINIMUM_JAVA = 21  # l'événement jdk.SecurityProviderService manque aux anciens JDK
AGENT_JAVA = 24  # l'agent (mode et taille de clé) utilise l'API java.lang.classfile


def environment(directory: Path, root: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["CBOM_TRACE_FILE"] = str(directory / "events.jsonl")
    env["CBOM_TRACE_ROOT"] = str(root)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(HOOKS), env.get("PYTHONPATH", "")) if p)
    # Les guillemets protègent les chemins contenant des espaces.
    env["NODE_OPTIONS"] = f'{env.get("NODE_OPTIONS", "")} --require "{HOOKS / "tracer.js"}"'.strip()
    recording = f"filename={directory}/jfr-%p.jfr," + ",".join(
        f"{event}#enabled=true,{event}#stackTrace=true" for event in JFR_EVENTS)
    if " " not in str(directory):  # JAVA_TOOL_OPTIONS ne permet pas de protéger les espaces
        options = f"-Xlog:jfr*=off -XX:StartFlightRecording:{recording}"
        if agent := build_agent(directory):
            options += f" -javaagent:{agent}"
        env["JAVA_TOOL_OPTIONS"] = f"{env.get('JAVA_TOOL_OPTIONS', '')} {options}".strip()
    return env


def jfr_binary() -> str | None:
    home = os.environ.get("JAVA_HOME")
    if home and (Path(home) / "bin" / "jfr").is_file():
        return str(Path(home) / "bin" / "jfr")
    found = shutil.which("jfr")
    if found:
        return found
    java = shutil.which("java")
    if java is None:
        return None
    done = subprocess.run([java, "-XshowSettings:properties", "-version"],  # noqa: S603
                          capture_output=True, text=True, timeout=60)
    for line in done.stderr.splitlines():
        if line.strip().startswith("java.home ="):
            candidate = Path(line.split("=", 1)[1].strip()) / "bin" / "jfr"
            return str(candidate) if candidate.is_file() else None
    return None


def java_major_version() -> int | None:
    java = shutil.which("java")
    if java is None:
        return None
    done = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=60)  # noqa: S603
    found = re.search(r'version "(\d+)', done.stderr)
    return int(found.group(1)) if found else None


def build_agent(directory: Path) -> Path | None:
    """Compile l'agent sur ce poste ; None si Java est trop ancien ou la compilation échoue."""
    javac, jar = shutil.which("javac"), shutil.which("jar")
    if javac is None or jar is None or (java_major_version() or 0) < AGENT_JAVA:
        return None
    classes = directory / "agent-classes"
    manifest = directory / "agent-manifest.txt"
    manifest.write_text("Premain-Class: cbom.CbomAgent\nCan-Retransform-Classes: true\n"
                        "Boot-Class-Path: cbom-agent.jar\n", encoding="ascii")
    output = directory / "cbom-agent.jar"
    for command in ([javac, "-d", str(classes), str(HOOKS / "CbomAgent.java")],
                    [jar, "--create", "--file", str(output), "--manifest", str(manifest), "-C", str(classes), "."]):
        done = subprocess.run(command, capture_output=True, timeout=180)  # noqa: S603
        if done.returncode != 0:
            return None
    return output


def java_sources(root: Path) -> dict[str, str]:
    """« paquet/Classe » -> chemin relatif du fichier source."""
    found: dict[str, str] = {}
    for path in root.rglob("*.java"):
        relative = path.relative_to(root).as_posix()
        parts = relative[:-5].split("/")
        for start in range(len(parts)):
            found.setdefault("/".join(parts[start:]), relative)
    return found


def java_events(recording: dict[str, Any], sources: dict[str, str]) -> list[dict[str, Any]]:
    events = []
    for event in recording.get("recording", {}).get("events", []):
        values = event.get("values", {})
        frames = (values.get("stackTrace") or {}).get("frames", [])
        for frame in frames:
            method = frame.get("method") or {}
            name = str((method.get("type") or {}).get("name", "")).replace(".", "/").split("$")[0]
            if name not in sources:
                continue
            common = {"language": "Java", "path": sources[name], "line": int(frame.get("lineNumber", 0))}
            if event.get("type") == "jdk.SecurityProviderService":
                events.append({**common, "api": f"{values.get('type')}.getInstance",
                               "algorithm": str(values.get("algorithm")), "service": str(values.get("type"))})
            elif event.get("type") == "jdk.TLSHandshake":
                events.append({**common, "api": "TLS", "algorithm": str(values.get("protocolVersion"))})
            break
    return events


def _locate_agent_events(events: list[dict[str, Any]], root: Path) -> list[dict[str, Any]]:
    """L'agent Java donne un nom de classe : on le traduit en fichier du projet."""
    if not any("class" in e for e in events):
        return events
    sources = java_sources(root)
    located = []
    for event in events:
        if "class" not in event:
            located.append(event)
            continue
        name = str(event.pop("class")).replace(".", "/").split("$")[0]
        if name in sources:
            located.append({**event, "path": sources[name]})
    return located


def collect(directory: Path, root: Path) -> tuple[list[dict[str, Any]], list[str]]:
    events: list[dict[str, Any]] = []
    notes: list[str] = []
    log = directory / "events.jsonl"
    if log.is_file():
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    events = _locate_agent_events(events, root)
    from_agent = {(e["path"], e["line"], e["service"]) for e in events if e.get("language") == "Java"}
    recordings = sorted(directory.glob("jfr-*.jfr"))
    if recordings:
        binary = jfr_binary()
        if binary is None:
            notes.append("enregistrements Java présents mais outil « jfr » introuvable")
        else:
            sources = java_sources(root)
            for recording in recordings:
                done = subprocess.run(  # noqa: S603
                    [binary, "print", "--json", "--events", ",".join(JFR_EVENTS), str(recording)],
                    capture_output=True, text=True, timeout=300)
                try:
                    # L'agent est plus précis : ses lignes remplacent celles de Flight Recorder.
                    events += [e for e in java_events(json.loads(done.stdout), sources)
                               if (e["path"], e["line"], e.get("service")) not in from_agent]
                except ValueError:
                    notes.append(f"enregistrement Java illisible : {recording.name}")
    if recordings and (major := java_major_version()) is not None and major < MINIMUM_JAVA:
        notes.append(f"Java {major} : les algorithmes ne sont enregistrés qu'à partir de Java {MINIMUM_JAVA}")
    unique = {json.dumps(e, sort_keys=True): e for e in events}
    return [unique[k] for k in sorted(unique)], notes


def run(command: list[str], root: Path, output: Path, cwd: Path | None = None,
        timeout: int | None = None) -> int:
    with tempfile.TemporaryDirectory(prefix="cbom-trace-") as temporary:
        directory = Path(temporary).resolve()
        try:
            # La sortie de la commande observée part sur stderr : stdout reste celle du rapport.
            code = subprocess.run(  # noqa: S603
                command, env=environment(directory, root), cwd=cwd, timeout=timeout,
                stdout=2 if cwd is not None else None).returncode
        except OSError as error:
            print(f"cbom-trace : commande impossible : {error}", file=sys.stderr)
            return 2
        events, notes = collect(directory, root)
    output.write_text(json.dumps({"tool": "cbom-trace", "format": FORMAT, "command_exit_code": code,
                                  "notes": notes, "events": events}, indent=2) + "\n", encoding="utf-8")
    usages = sum("line" in event for event in events)
    print(f"cbom-trace : {usages} usage(s) cryptographique(s) observé(s) -> {output}", file=sys.stderr)
    for note in notes:
        print(f"cbom-trace : {note}", file=sys.stderr)
    return code


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="cbom-trace",
        description="Exécute une commande (vos tests) et relève la cryptographie réellement appelée. "
                    "Cette commande EXÉCUTE du code : ne l'utilisez que sur du code de confiance.")
    parser.add_argument("-o", "--output", type=Path, default=Path("cbom-runtime.json"))
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="dossier du projet observé")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- commande à exécuter")
    arguments = parser.parse_args(argv)
    command = arguments.command[1:] if arguments.command[:1] == ["--"] else arguments.command
    if not command:
        parser.error("indiquer la commande après « -- », par exemple : cbom-trace -- pytest -q")
    sys.exit(run(command, arguments.root.resolve(), arguments.output))


if __name__ == "__main__":
    main()
