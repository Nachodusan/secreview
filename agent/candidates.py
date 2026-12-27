"""Paso 2 del bucle: triaje barato de hunks, sin llamar al modelo.

Por especialista, un hunk es candidato si toca:
  - un SUMIDERO: una línea agregada, o una línea de una función modificada por el diff,
    matchea un patrón de sumidero del especialista;
  - una FUENTE: un punto de entrada (list_entrypoints) cae en una línea agregada;
  - un SANITIZADOR BORRADO: una línea eliminada matchea un sanitizador del especialista
    (típico de un PR que "simplifica" y abre un agujero).
Si no toca nada de eso, se descarta y el motivo queda en la traza.

Los disparadores se agrupan por función contenedora: una sola investigación por función.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from agent.diff import FileDiff, Hunk
from agent.specialists import Specialist
from codeindex.ts_extract import FileFacts

CODE_EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".html", ".htm")

# Cuando ningún parser reconoce el archivo (PHP) o la línea cae fuera de toda función, se
# agrupa por bloques de tamaño fijo en vez de mandar el archivo entero al modelo: un HTML de
# 1500 líneas no entra en el contexto y, si entrara, diluiría el análisis.
BLOCK = 60


@dataclass
class Trigger:
    kind: str  # sink | source | sanitizer_removed
    file: str
    line: int  # línea en la versión nueva (para sanitizer_removed: la vieja, ver `old_line`)
    text: str
    sink_class: str | None = None
    cwe: str | None = None
    entry_type: str | None = None
    old_line: int | None = None
    changed: bool = True  # la línea misma está en el diff (no solo su función)
    via: str | None = None  # sumidero alcanzable: función desde la que se llega

    def describe(self) -> str:
        if self.kind == "sink" and self.via:
            return (f"{self.file}:{self.line} is a {self.sink_class} sink ({self.cwe}) reachable from {self.via} "
                    f"through its calls: {self.text.strip()}")
        if self.kind == "sink":
            where = "changed line" if self.changed else "unchanged line inside a changed function"
            return f"{self.file}:{self.line} ({where}) looks like a {self.sink_class} sink ({self.cwe}): {self.text.strip()}"
        if self.kind == "source":
            return f"{self.file}:{self.line} reads untrusted input ({self.entry_type}): {self.text.strip()}"
        return (f"{self.file} (old line {self.old_line}) the PR REMOVED what looks like a sanitizer for "
                f"{self.sink_class}: {self.text.strip()}")


@dataclass
class Candidate:
    specialist: str
    file: str
    function: str  # nombre calificado o "<module>"
    start: int
    end: int
    triggers: list[Trigger] = field(default_factory=list)
    hunks: list[Hunk] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.specialist}:{self.file}::{self.function}"

    def sink_triggers(self) -> list[Trigger]:
        return [t for t in self.triggers if t.kind == "sink"]


@dataclass
class Discard:
    specialist: str
    file: str
    hunk: str
    reason: str


def is_block(qualname: str) -> bool:
    """¿Es un contenedor sintético (bloque de líneas o módulo) y no una función real?"""
    return qualname == "<module>" or qualname.startswith("<block@")


def _enclosing(facts: FileFacts | None, line: int, n_lines: int | None = None) -> tuple[str, int, int]:
    """Función más interna que contiene la línea; si no hay ninguna, el bloque de líneas."""
    best = None
    for s in facts.scopes if facts else []:
        if s.start <= line <= s.end and (best is None or s.end - s.start < best.end - best.start):
            if not any(sym.qualname == s.qualname and sym.kind == "class" for sym in facts.symbols):
                best = s
    if best is None:
        lo = ((line - 1) // BLOCK) * BLOCK + 1
        hi = lo + BLOCK - 1
        if n_lines:
            hi = min(hi, n_lines)
        return f"<block@{lo}-{hi}>", lo, hi
    return best.qualname, best.start, best.end


def select_candidates(spec: Specialist, diff: list[FileDiff], facts: dict[str, FileFacts],
                      source_lines: dict[str, dict[int, str]], file_lines: dict[str, list[str]]
                      ) -> tuple[list[Candidate], list[Discard]]:
    """`source_lines`: por archivo, líneas con un entrypoint -> tipo. `file_lines`: contenido
    actual de los archivos del diff (versión nueva)."""
    groups: dict[tuple[str, str], Candidate] = {}
    discards: list[Discard] = []
    for fd in diff:
        if fd.binary or fd.deleted or not fd.path.endswith(CODE_EXTS):
            for h in fd.hunks:
                discards.append(Discard(spec.id, fd.path, h.header, "no es código fuente analizable (binario, borrado o sin extensión conocida)"))
            continue
        ff = facts.get(fd.path)
        lines = file_lines.get(fd.path, [])
        for h in fd.hunks:
            triggers: list[Trigger] = []
            added_lines = {ln for ln, _ in h.added}
            for ln, text in h.added:
                for sink in spec.sinks:
                    if sink.matches_at(lines, ln - 1) if lines else sink.matches(text):
                        triggers.append(Trigger("sink", fd.path, ln, text, sink.name, sink.cwe))
                entry = source_lines.get(fd.path, {}).get(ln)
                if entry and spec.entrypoints:
                    triggers.append(Trigger("source", fd.path, ln, text, entry_type=entry))
            for old, text in h.removed:
                for sink in spec.sinks:
                    if sink.sanitizer_in(text):
                        # ubicarlo en la versión nueva: la línea nueva más cercana del hunk
                        near = min((n for _, _, n, _ in h.lines if n is not None), default=h.new_start,
                                   key=lambda n: abs(n - (h.new_start + (old - h.old_start))))
                        triggers.append(Trigger("sanitizer_removed", fd.path, near, text, sink.name, sink.cwe,
                                                old_line=old))
            # sumideros sin cambios dentro de las funciones que el hunk modifica
            touched = {_enclosing(ff, ln, len(lines)) for ln in (added_lines or {t.line for t in triggers})}
            if not added_lines and h.removed:
                touched |= {_enclosing(ff, n, len(lines)) for _, _, n, _ in h.lines if n is not None}
            for qual, start, end in touched:
                if is_block(qual):
                    continue  # el bloque ya trae sus sumideros por línea agregada
                for ln in range(start, min(end, len(lines)) + 1):
                    if ln in added_lines:
                        continue
                    text = lines[ln - 1]
                    for sink in spec.sinks:
                        if sink.matches_at(lines, ln - 1):
                            triggers.append(Trigger("sink", fd.path, ln, text, sink.name, sink.cwe, changed=False))
            if not triggers:
                discards.append(Discard(spec.id, fd.path, h.header,
                                        "no toca fuentes, sumideros ni sanitizadores de este especialista"))
                continue
            # un trigger de fuente/sanitizador sin ningún sumidero posible en la función queda,
            # porque el sumidero puede estar en otra función: lo decide la investigación
            for t in triggers:
                qual, start, end = _enclosing(ff, t.line, len(lines))
                key = (fd.path, qual)
                cand = groups.get(key)
                if cand is None:
                    cand = groups[key] = Candidate(spec.id, fd.path, qual, start, end)
                if not any((x.kind, x.line, x.sink_class) == (t.kind, t.line, t.sink_class) for x in cand.triggers):
                    cand.triggers.append(t)
                if h not in cand.hunks:
                    cand.hunks.append(h)
    # prioridad: primero las funciones con un sumidero en líneas cambiadas
    ordered = sorted(groups.values(), key=lambda c: (not any(t.kind == "sink" and t.changed for t in c.triggers),
                                                     not c.sink_triggers(), c.file, c.start))
    return ordered, discards
