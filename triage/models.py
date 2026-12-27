"""Esquemas de la fase 4. Todo finding que entra termina en el JSON de salida, con estado
y motivo: nada se descarta en silencio."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["explotable", "no_explotable", "incierto"]
Status = Literal["mostrado", "incierto", "descartado", "suprimido", "fuera_del_pr"]


class Origin(BaseModel):
    """Un finding tal como lo emitió un analizador, antes de fusionar."""

    analyzer: str  # agent | semgrep | <nombre del archivo de entrada>
    file: str
    line: int
    cwe: str
    severity: str
    confidence: float
    reasoning: str
    rule_id: str | None = None
    # Dónde se USA la ruta, cuando `mover_a_la_composicion` movió este hallazgo a la línea donde
    # se arma. La línea que se reporta sigue siendo la de composición (D-033, D-037); ésta existe
    # porque CodeQL pone su sumidero en el uso, no en la composición, y el pase de rastreo tiene
    # que preguntarle por la línea correcta. `None` = la atribución no movió nada: no hay línea
    # de uso y no se inventa.
    linea_de_uso: int | None = None


class TriageDecision(BaseModel):
    verdict: Verdict
    source_controllable: str = "unknown"
    sanitizer_matches_sink: str = "unknown"
    reachable: str = "unknown"
    justification: str = ""
    model_verdict: str = ""  # lo que dijo el modelo, si el veredicto final se ajustó por coherencia
    verdict_note: str = ""
    valid_output: bool = True
    raw_output: str = ""
    attempts: int = 1
    duration_ms: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0


class TriagedFinding(BaseModel):
    id: str  # hash semántico: estable aunque la línea se mueva
    file: str
    line: int
    cwe: str
    family: str
    severity: str
    confidence: float
    function: str = "<module>"
    origins: list[Origin]
    status: Status = "mostrado"
    motive: str = ""
    triage: TriageDecision | None = None
    priority: float = 0.0

    @property
    def analyzers(self) -> list[str]:
        return sorted({o.analyzer for o in self.origins})


class RunMetrics(BaseModel):
    input_findings: int
    after_dedupe: int
    out_of_pr: int
    suppressed: int
    triaged: int
    explotable: int
    incierto: int
    descartado: int
    shown: int  # explotable + incierto
    llm_calls: int
    invalid_llm_outputs: int
    untriaged: int = 0  # se quedaron sin triar por el presupuesto de tiempo del servidor MCP
    reused: int = 0     # veredicto reusado de una pasada anterior (su grupo de orígenes no cambió)
    seconds: float
    by_severity_shown: dict[str, int] = Field(default_factory=dict)
    by_analyzer_input: dict[str, int] = Field(default_factory=dict)

    @property
    def noise_reduction(self) -> float:
        """Fracción de findings (ya deduplicados y dentro del PR) que no se muestran como explotables."""
        base = self.after_dedupe - self.out_of_pr
        return 0.0 if base <= 0 else 1 - self.explotable / base


class TriageRun(BaseModel):
    meta: dict[str, Any]
    metrics: RunMetrics
    findings: list[TriagedFinding]
