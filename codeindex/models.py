"""Esquemas de respuesta del índice. Son los mismos para los dos backends.

Toda respuesta dice qué backend contestó y si la respuesta es COMPLETA:
  - complete=True: el backend analizó con garantías (dentro de su modelo) y no hubo
    timeout. Una lista vacía significa "no hay".
  - complete=False: el backend aproximó (p. ej. tree-sitter resolviendo llamadas por
    nombre) o no terminó. Una lista vacía significa "no encontré", NO "no hay".
Aparte, truncated=True indica que el presupuesto de salida cortó la lista.
"""

from __future__ import annotations

from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, Field, computed_field

Backend = Literal["codeql", "treesitter"]
Level = Literal["exact", "approximate", "unsupported"]

T = TypeVar("T")


class SymbolHit(BaseModel):
    id: str  # "<archivo>::<nombre calificado>", el que aceptan find_callers/find_callees
    file: str
    line: int
    kind: str  # function | method | class | variable
    signature: str
    end_line: int | None = None


class CallerHit(BaseModel):
    file: str
    line: int  # línea de la llamada
    caller_id: str


class CalleeHit(BaseModel):
    file: str
    line: int  # línea de la llamada
    callee_id: str  # "<archivo>::<nombre>" si se resolvió dentro del repo; "external::<texto>" si no
    resolved: bool = True


class FlowStep(BaseModel):
    file: str
    line: int
    expr: str


class FlowPath(BaseModel):
    steps: list[FlowStep]


class EntrypointHit(BaseModel):
    file: str
    line: int
    entry_type: str  # p. ej. "api_web.query_params" o "codeql.remote"
    expr: str = ""


class ToolResponse(BaseModel, Generic[T]):
    tool: str
    backend: Backend
    complete: bool
    truncated: bool = False
    timed_out: bool = False
    total: int = 0  # resultados antes de truncar
    notes: list[str] = Field(default_factory=list)
    error: str | None = None
    results: list[T] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def conclusive(self) -> bool:
        """Se puede confiar en la respuesta tal cual, incluida una lista vacía."""
        return self.complete and not self.truncated and not self.timed_out and self.error is None


class SourceResponse(BaseModel):
    tool: str = "get_source"
    backend: Backend
    complete: bool
    truncated: bool = False
    file: str
    start: int
    end: int  # última línea efectivamente devuelta
    text: str = ""
    error: str | None = None


class Capability(BaseModel):
    level: Level
    notes: str = ""


class Capabilities(BaseModel):
    """Lo que un backend puede garantizar, por herramienta. El agente lo lee para saber
    cuándo una respuesta negativa no es concluyente."""

    backend: Backend
    find_symbol: Capability
    get_source: Capability
    find_callers: Capability
    find_callees: Capability
    trace_dataflow: Capability
    list_entrypoints: Capability
