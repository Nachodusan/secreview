"""Parser de diffs unificados (git diff)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


@dataclass
class Hunk:
    file: str
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section: str = ""
    added: list[tuple[int, str]] = field(default_factory=list)  # (línea nueva, texto)
    removed: list[tuple[int, str]] = field(default_factory=list)  # (línea vieja, texto)
    context: list[tuple[int, str]] = field(default_factory=list)  # (línea nueva, texto)
    lines: list[tuple[str, int | None, int | None, str]] = field(default_factory=list)  # (tipo, vieja, nueva, texto)

    @property
    def header(self) -> str:
        return f"@@ -{self.old_start},{self.old_count} +{self.new_start},{self.new_count} @@{self.section}"

    @property
    def new_range(self) -> tuple[int, int]:
        return self.new_start, self.new_start + max(self.new_count, 1) - 1

    def render(self, start: int | None = None, end: int | None = None) -> str:
        """El hunk con números de línea nuevos (o viejos para lo borrado), para el prompt.
        Con start/end se muestran solo las líneas de ese rango (versión nueva): un hunk que
        agrega varias funciones seguidas no tiene que contaminar el análisis de una sola."""
        rows = self.lines
        if start is not None and end is not None:
            anchors: list[int] = []
            nxt = None
            for kind, _, new, _ in reversed(self.lines):
                nxt = new if new is not None else nxt
                anchors.append(nxt if nxt is not None else self.new_start + self.new_count)
            anchors.reverse()
            rows = [ln for ln, a in zip(self.lines, anchors) if start <= a <= end]
        out = [f"--- {self.file} {self.header}" + (f" (only lines {start}-{end} shown)" if start is not None else "")]
        for kind, old, new, text in rows:
            if kind == "+":
                out.append(f"{new:>5} + {text}")
            elif kind == "-":
                out.append(f"{'(' + str(old) + ')':>5} - {text}")
            else:
                out.append(f"{new:>5}   {text}")
        return "\n".join(out)


@dataclass
class FileDiff:
    old_path: str | None
    new_path: str | None
    hunks: list[Hunk] = field(default_factory=list)
    binary: bool = False

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def deleted(self) -> bool:
        return self.new_path is None


def _strip_prefix(p: str) -> str | None:
    p = p.strip().split("\t")[0]
    if p == "/dev/null":
        return None
    if p.startswith(("a/", "b/")):
        return p[2:]
    return p


def parse_unified_diff(text: str) -> list[FileDiff]:
    """Cada hunk declara cuántas líneas viejas y nuevas trae; se consumen exactamente esas.
    Así una línea borrada que empieza con '-- ' no se confunde con un encabezado."""
    files: list[FileDiff] = []
    current: FileDiff | None = None
    hunk: Hunk | None = None
    old_no = new_no = old_left = new_left = 0
    for raw in text.splitlines():
        if hunk is not None and (old_left > 0 or new_left > 0):
            if raw.startswith("\\"):
                continue  # "\ No newline at end of file"
            tag, body = (raw[:1], raw[1:]) if raw else (" ", "")
            if tag == "+":
                hunk.added.append((new_no, body))
                hunk.lines.append(("+", None, new_no, body))
                new_no += 1
                new_left -= 1
            elif tag == "-":
                hunk.removed.append((old_no, body))
                hunk.lines.append(("-", old_no, None, body))
                old_no += 1
                old_left -= 1
            else:
                hunk.context.append((new_no, body))
                hunk.lines.append((" ", old_no, new_no, body))
                old_no += 1
                new_no += 1
                old_left -= 1
                new_left -= 1
            continue
        hunk = None
        if raw.startswith("diff --git "):
            current = None
        elif raw.startswith("--- "):
            current = FileDiff(old_path=_strip_prefix(raw[4:]), new_path=None)
            files.append(current)
        elif raw.startswith("+++ ") and current is not None:
            current.new_path = _strip_prefix(raw[4:])
        elif raw.startswith("Binary files"):
            m = re.match(r"Binary files (.+) and (.+) differ", raw)
            if m:
                files.append(FileDiff(old_path=_strip_prefix(m.group(1)), new_path=_strip_prefix(m.group(2)), binary=True))
        elif (m := _HUNK_RE.match(raw)) and current is not None:
            hunk = Hunk(file=current.path, old_start=int(m.group(1)),
                        old_count=int(m.group(2)) if m.group(2) is not None else 1,
                        new_start=int(m.group(3)), new_count=int(m.group(4)) if m.group(4) is not None else 1,
                        section=m.group(5))
            current.hunks.append(hunk)
            old_no, new_no = hunk.old_start, hunk.new_start
            old_left, new_left = hunk.old_count, hunk.new_count
    return [f for f in files if f.hunks or f.binary]
