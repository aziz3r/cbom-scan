"""Code rangé dans un autre format : notebooks Jupyter, composants Vue et Svelte.

Les numéros de ligne renvoient au fichier d'origine pour Vue et Svelte, et au code
des cellules concaténées pour les notebooks (la cellule est indiquée).
"""

from __future__ import annotations

import json
import re

_SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.DOTALL | re.IGNORECASE)


def component_script(content: str) -> tuple[str, bool]:
    """(code des balises <script> à leurs lignes d'origine, est-ce du TypeScript)."""
    lines = [""] * (content.count("\n") + 1)
    typescript = False
    for match in _SCRIPT.finditer(content):
        typescript = typescript or 'lang="ts"' in match.group(1) or "lang='ts'" in match.group(1)
        first = content.count("\n", 0, match.start(2))
        for offset, line in enumerate(match.group(2).split("\n")):
            lines[first + offset] += line
    return "\n".join(lines), typescript


def notebook_cells(content: str) -> list[tuple[int, str]] | None:
    """[(numéro de cellule, code)] ; None si le notebook est illisible."""
    try:
        document = json.loads(content)
        cells = document["cells"] if "cells" in document else document["worksheets"][0]["cells"]
        found = []
        for number, cell in enumerate(cells, 1):
            if cell.get("cell_type") != "code":
                continue
            source = cell.get("source", cell.get("input", ""))
            code = "".join(source) if isinstance(source, list) else str(source)
            # Les commandes magiques et shell d'IPython ne sont pas du Python.
            code = "\n".join("" if line.lstrip().startswith(("%", "!")) else line for line in code.split("\n"))
            found.append((number, code))
        return found
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        return None
