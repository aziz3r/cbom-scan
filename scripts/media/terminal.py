#!/usr/bin/env python3
"""Lance les commandes de la démonstration et convertit leur sortie réelle en HTML.

    python scripts/media/terminal.py sortie.json
"""

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

ROOT = Path(__file__).resolve().parents[2]
WIDTH = 108
THEME = TerminalTheme(
    (13, 17, 23), (201, 209, 217),
    [(72, 79, 88), (255, 123, 114), (63, 185, 80), (210, 153, 34), (88, 166, 255), (188, 140, 255), (57, 197, 207),
     (177, 186, 196)],
    [(110, 118, 129), (255, 161, 152), (86, 211, 100), (227, 179, 65), (121, 192, 255), (210, 168, 255),
     (86, 212, 221), (240, 246, 252)])
SCENES = {
    "statique": ("cbom-scan examples/vulnerable --static-only",
                 ["examples/vulnerable", "--static-only", "--no-config"]),
    "execution": ("cbom-scan examples/execution", ["examples/execution", "--no-learn"]),
}


def html_line(line: str) -> str:
    console = Console(record=True, width=WIDTH, file=io.StringIO(), force_terminal=True)
    console.print(Text.from_ansi(line), soft_wrap=True, end="")
    return console.export_html(theme=THEME, inline_styles=True, code_format="{code}")


def run(arguments: list[str]) -> list[str]:
    environment = {**os.environ, "COLUMNS": str(WIDTH), "FORCE_COLOR": "1"}
    environment.pop("PYTHONPATH", None)
    command = [str(Path(sys.executable).parent / "cbom-scan"), *arguments, "--no-cbom"]
    done = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True, check=False)
    lines = (done.stderr + done.stdout).rstrip().split("\n")
    return [html_line(line) for line in lines]


if __name__ == "__main__":
    scenes = {name: {"command": shown, "lines": run(arguments)} for name, (shown, arguments) in SCENES.items()}
    Path(sys.argv[1]).write_text(json.dumps(scenes), encoding="utf-8")
