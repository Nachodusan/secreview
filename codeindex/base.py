"""Protocolo común de los backends y utilidades compartidas (ids, get_source, respuestas)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from codeindex.budget import fit_lines
from codeindex.models import (
    Backend,
    CalleeHit,
    CallerHit,
    Capabilities,
    EntrypointHit,
    FlowPath,
    SourceResponse,
    SymbolHit,
    ToolResponse,
)

DEFAULT_LIST_TOKENS = 1500
DEFAULT_SOURCE_TOKENS = 2000


def norm_rel(path: str) -> str:
    """Ruta relativa normalizada ('./app/x.py' -> 'app/x.py'), sin comerse '.github'."""
    p = path.strip().strip("<>`'\"").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def function_id(file: str, qualname: str) -> str:
    return f"{file}::{qualname}"


def parse_function_id(fid: str) -> tuple[str, str]:
    if "::" not in fid:
        raise ValueError(f"id de función inválido {fid!r}: se espera '<archivo>::<nombre calificado>'")
    file, qual = fid.split("::", 1)
    return norm_rel(file), qual.strip().strip("<>`'\"").strip() if not qual.strip().startswith("<anonymous") else qual.strip()


@dataclass(frozen=True)
class NodeRef:
    kind: str  # line | function
    file: str
    line: int | None = None
    qualname: str | None = None


_LINE_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?::\d+)?$")


def parse_node(spec: str) -> NodeRef:
    """'app/db.py:23' (cualquier expresión de esa línea) o 'app/db.py::run_query'
    (los parámetros de esa función)."""
    spec = spec.strip()
    if "::" in spec:
        file, qual = parse_function_id(spec)
        return NodeRef("function", file, qualname=qual)
    m = _LINE_RE.match(spec)
    if not m:
        raise ValueError(f"nodo inválido {spec!r}: usá 'archivo:línea' o 'archivo::función'")
    return NodeRef("line", norm_rel(m.group("file")), line=int(m.group("line")))


class CodeIndex(Protocol):
    """La interfaz que ve el agente. Los dos backends la implementan igual."""

    backend: Backend
    capabilities: Capabilities

    def find_symbol(self, name: str, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                    ) -> ToolResponse[SymbolHit]: ...

    def get_source(self, file: str, start: int, end: int, *, max_tokens: int | None = DEFAULT_SOURCE_TOKENS
                   ) -> SourceResponse: ...

    def find_callers(self, function_id: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CallerHit]: ...

    def find_callees(self, function_id: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                     ) -> ToolResponse[CalleeHit]: ...

    def trace_dataflow(self, from_node: str, to_node: str, *, max_tokens: int | None = DEFAULT_LIST_TOKENS,
                       timeout: float | None = None) -> ToolResponse[FlowPath]: ...

    def list_entrypoints(self, kind: str | None = None, *, max_tokens: int | None = DEFAULT_LIST_TOKENS
                         ) -> ToolResponse[EntrypointHit]: ...


def read_source(repo: Path, backend: Backend, file: str, start: int, end: int, max_tokens: int | None,
                known_files: set[str]) -> SourceResponse:
    """Implementación común: el código fuente es el mismo para los dos backends.
    Las líneas vienen numeradas ("  12 | código") para que el agente pueda citar archivo:línea."""
    rel = norm_rel(file)
    if rel not in known_files:
        return SourceResponse(backend=backend, complete=False, file=file, start=start, end=start,
                              error=f"el archivo {file!r} no está en el índice")
    lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, start)
    end = min(len(lines), max(start, end))
    width = len(str(end))
    numbered = [f"{i:>{width}} | {lines[i - 1]}" for i in range(start, end + 1)]
    kept, truncated = fit_lines(numbered, max_tokens)
    return SourceResponse(backend=backend, complete=True, truncated=truncated, file=rel, start=start,
                          end=start + len(kept) - 1, text="\n".join(kept))
