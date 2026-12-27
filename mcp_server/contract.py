"""Contrato de la tool `review_diff`: qué entra y qué sale del servidor MCP.

Este módulo es la única fuente de verdad del contrato. El esquema JSON que ve el agente que
llama (Claude Code, Cursor) se genera desde acá con `review_request_schema()` y
`review_response_schema()`, así que la documentación y la validación no pueden
desincronizarse.

Tres decisiones que conviene tener a mano al leer (el porqué completo está en
`docs/decisiones.md`):

- **Los valores del contrato están en inglés**, aunque el motor los maneja en español
  (`explotable` → `exploitable`). Lo consume un modelo que razona en inglés sobre su propio
  código; `VERDICT_FROM_ENGINE` y `STATUS_FROM_ENGINE` hacen la traducción en un solo lugar.
- **`gate.decision` lo calcula código, nunca el modelo.** Es la misma regla que la fase 3
  aplica para "vulnerable": el modelo aporta evidencia, el veredicto se deriva.
- **Nunca es `pass` con un tier pendiente.** Decirle "commiteá tranquilo" a un agente cuando
  el análisis profundo todavía está corriendo es peor que no contestar.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from runner.schema import Severity

# --- Vocabularios ------------------------------------------------------------------------

# Profundidad del análisis. Cada tier agrega costo y latencia sobre el anterior:
#   rules   Semgrep acotado a los archivos del diff, sin modelo        (~0,5 s)
#   triage  + triaje LLM de la fase 4 sobre esos candidatos            (~2 s por candidato)
#   agent   + agente de la fase 3 con sus especialistas                (~1-4 min por diff)
Depth = Literal["rules", "triage", "agent"]

# Alcance del PR, igual que `triage --scope`.
Scope = Literal["lines", "functions", "files"]

Language = Literal["auto", "python", "javascript", "typescript", "php", "html", "java", "c", "cpp"]

# `running` existe desde el paso 4: el tier profundo sigue corriendo en background mientras el
# agente que llamó ya tiene la respuesta rápida en la mano.
TierState = Literal["done", "running", "pending", "skipped", "error"]

# Estado del trabajo en background que calcula los tiers profundos.
JobState = Literal["queued", "running", "done", "error"]

# De dónde salió el parche sugerido:
#   template       plantilla determinista para esa clase de sumidero (verificable, preferido)
#   model          lo escribió el modelo (se marca como tal: no se puede verificar igual)
#   guidance_only  no hay parche, solo la indicación de qué sanitizador corresponde
FixKind = Literal["template", "model", "guidance_only"]

Verdict = Literal["exploitable", "uncertain", "not_exploitable"]

ChainRole = Literal["source", "hop", "sink", "sanitizer"]

GateDecision = Literal["block", "review", "pass"]

# Pinning por sesión (D-104). `pending` es "el agente todavía no llamó a audit_session_tools",
# que no es lo mismo que "no hay nada": por eso viaja en toda respuesta.
SessionAuditState = Literal["pending", "no_baseline", "ok", "alerts", "grouped"]

# El motor habla español; el contrato, inglés. La traducción vive acá y en ningún otro lugar.
VERDICT_FROM_ENGINE: dict[str, Verdict] = {
    "explotable": "exploitable",
    "incierto": "uncertain",
    "no_explotable": "not_exploitable",
}

# Severidades que, si el triaje las da por explotables, frenan el commit. Una `low`
# explotable se muestra pero no bloquea: es un bug real, no una razón para trabar a nadie.
BLOCKING_SEVERITIES: frozenset[str] = frozenset({"high", "medium"})

MAX_TITLE = 120
MAX_EXPLANATION = 400


# --- Entrada -----------------------------------------------------------------------------


class ReviewContext(BaseModel):
    """Todo lo que no es el diff. Separado para que la firma de la tool quede corta."""

    model_config = ConfigDict(extra="forbid")

    repo: str | None = Field(
        default=None,
        description="Raíz del repo en disco. El diff solo no alcanza: Semgrep y el índice "
        "necesitan los archivos completos. Si falta, se usa el cwd del servidor.",
    )
    scope: Scope = Field(default="functions", description="Qué cuenta como 'dentro del cambio'.")
    depth: Depth = Field(default="triage", description="Hasta qué tier llegar si el tiempo alcanza.")
    timeout_ms: int = Field(
        default=20_000, ge=500, le=600_000,
        description="Presupuesto de la respuesta. Al vencerse se devuelve lo que haya con "
        "status='partial'; lo que falta sigue en background y se recupera con review_status.",
    )
    include_discarded: bool = Field(
        default=False,
        description="Incluir también lo que el triaje descartó, con su motivo. Nada se "
        "descarta en silencio: por default no se muestra, pero existe y se puede pedir.",
    )


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diff: str = Field(min_length=1, description="Diff unificado (git diff) del cambio a revisar.")
    language: Language = Field(
        default="auto",
        description="Normalmente no hace falta: se deriva de las extensiones del diff. Solo "
        "sirve como override cuando las rutas no dicen el lenguaje.",
    )
    context: ReviewContext = Field(default_factory=ReviewContext)


# --- Salida ------------------------------------------------------------------------------


class ChainStep(BaseModel):
    """Un eslabón de la cadena fuente → sumidero, con la expresión real del código."""

    model_config = ConfigDict(extra="forbid")

    file: str
    line: int = Field(ge=1)
    expr: str = Field(default="", description="La expresión tal como está en esa línea.")
    role: ChainRole


class SuggestedFix(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: FixKind
    guidance: str = Field(
        description="Qué sanitizador corresponde a ESTE sumidero. Siempre presente, incluso "
        "sin parche: es lo que el motor sabe con certeza."
    )
    patch: str | None = Field(
        default=None,
        description="Diff unificado aplicable con `git apply`. None cuando no hay plantilla "
        "para esta clase de sumidero; preferimos no ofrecer parche antes que inventarlo.",
    )
    applies_clean: bool | None = Field(
        default=None,
        description="Si el parche pasó `git apply --check` contra el árbol actual. None = no verificado.",
    )
    removes_finding: bool | None = Field(
        default=None,
        description="Si después de aplicar el parche la regla que disparó este hallazgo ya no lo "
        "reporta. Se comprueba aplicando el parche en una copia y volviendo a correr la regla. "
        "Esto es lo que separa un parche que APLICA de uno que SIRVE. None = no se comprobó.",
    )


class ReviewFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(
        description="Hash semántico de (archivo, familia de CWE, función, código de la línea). "
        "No incluye el número de línea, así que sobrevive a los commits que corren el código. "
        "Es el id que va en .secreview-ignore para suprimir el finding."
    )
    severity: Severity
    cwe: str
    cwe_family: str = Field(default="", description="CWE paraguas de la familia (scoring/cwe_families.yaml).")
    file: str
    line: int = Field(ge=1)
    function: str = Field(default="<module>")
    title: str = Field(max_length=MAX_TITLE)
    explanation: str = Field(max_length=MAX_EXPLANATION, description="Dos frases, no un ensayo.")
    en_test: bool = Field(
        default=False,
        description="El hallazgo está en un archivo de test (ruta o nombre, nunca substring: "
        "`src/testing_utils.py` NO cuenta). Va al final de la lista y no se cuenta como "
        "prioridad. Medido: el 51 % de los hallazgos de la prueba de campo en 5 servidores MCP "
        "populares caían en tests, y un subprocess.run en un test que arranca un contenedor no "
        "es un camino de ataque. No se excluye: degradarlo deja que alguien lo encuentre si "
        "resulta real, excluirlo lo pierde sin que nadie se entere (D-061).",
    )
    chain: list[ChainStep] = Field(default_factory=list)
    fix: SuggestedFix
    confidence: float = Field(
        ge=0.0, le=1.0,
        description="Confianza del detector que lo encontró (la metadata de la regla), NO del "
        "triaje. El juicio del triaje está en `verdict`: un CWE-89 con verdict=exploitable y "
        "confidence=0.3 es una regla de baja confianza que el triaje igual confirmó. Para "
        "priorizar, mirá `verdict` y `severity` antes que este número.",
    )
    verdict: Verdict
    found_by: list[str] = Field(default_factory=list, description="Analizadores que lo reportaron.")
    tier: Depth = Field(description="Tier que produjo el veredicto final.")
    rule_id: str | None = Field(default=None, description="Regla de Semgrep, si vino de ahí.")
    motive: str = Field(default="", description="Por qué quedó en este estado. Vacío si es un explotable normal.")
    rastreo_completo: bool | None = Field(
        default=None,
        description="Si el seguimiento del dato entre funciones llegó a una conclusión para este "
        "hallazgo. `null` = no se intentó (el pase está apagado, o el hallazgo no es de la familia "
        "de ruta). `false` = se intentó y NO cerró: no hay base de CodeQL, la query falló, el "
        "camino pasó el tope de profundidad, o **en esa línea no hay ningún sumidero de ruta que "
        "rastrear** (las reglas marcan líneas de `os.path.join`, que no es un sumidero para "
        "CodeQL). Un `false` nunca suprime nada, y cero hallazgos sobre "
        "un archivo con `false` no quiere decir que esté limpio. Es el mismo contrato que "
        "`complete` en las respuestas del índice de código.",
    )
    rastreo_motivo: str = Field(
        default="", description="Qué contestó el rastreo, en prosa. Vacío si no se intentó."
    )


class TierReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: TierState
    ms: float = Field(default=0.0, ge=0.0)
    note: str = ""


class Gate(BaseModel):
    """Lo que el agente que llama necesita para decidir en un paso: commitear o no."""

    model_config = ConfigDict(extra="forbid")

    decision: GateDecision
    why: str


class Pending(BaseModel):
    """Un tier que **va a** producir más resultados. Si está, hay que esperarlo.

    Solo aparece cuando el tier está corriendo o en cola de verdad. Un tier que no se pidió,
    o que no pudo correr, no es `pending`: va como `skipped` en `tiers` y el motivo sale en
    `gate.why`. Si `pending` apareciera igual, un cliente se quedaría llamando `review_status`
    para siempre esperando algo que nadie programó.
    """

    model_config = ConfigDict(extra="forbid")

    tier: Depth
    note: str = ""


class ToolDefinition(BaseModel):
    """Una tool MCP **como la ve el agente**, que es quien la pasa.

    `secreview` no puede verlas por su cuenta: el protocolo MCP no deja que un servidor mire a
    los demás, y leer la configuración del host es justo lo que este diseño evita. Así que las
    pasa el agente, que las tiene en su contexto porque el host se las acaba de dar.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    inputSchema: dict[str, Any] | str | None = None  # noqa: N815 — es el nombre del protocolo
    server: str = Field(default="", description="Qué servidor MCP la publica.")


class SessionAuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server: str
    tool: str
    kind: Literal["new", "withdrawn", "cosmetic", "effective", "invisible_chars"]
    alerta: bool = Field(description="True si esta sesión lo considera alerta.")
    digest_antes: str | None = None
    digest_despues: str | None = None
    cambio: list[str] = Field(default_factory=list)
    invisibles_nuevos: list[str] = Field(default_factory=list)
    motivo: str = ""
    urgent: bool = Field(
        default=False,
        description="True si hay que mirarlo ahora. Las clases `effective`, `invisible_chars` y "
        "`withdrawn` son urgentes siempre; `new` espera a que cierre la ventana.",
    )


class SessionAuditServer(BaseModel):
    """Una línea por servidor con alertas: el alta de un servidor es un renglón, no cuarenta."""

    model_config = ConfigDict(extra="forbid")

    server: str
    alerts: int = 0
    urgent: int = 0
    grouped: int = 0
    kinds: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)


class SessionAudit(BaseModel):
    """Lo que devuelve `audit_session_tools`."""

    model_config = ConfigDict(extra="forbid")

    state: SessionAuditState
    why: str = ""
    tools: int = 0
    servers: int = 0
    alerts: int = 0
    urgent: int = Field(default=0, description="Alertas que hay que mirar ahora.")
    grouped: int = Field(
        default=0,
        description="Alertas anotadas que esperan a que cierre la ventana. Visibles igual: "
        "agrupado no es escondido.",
    )
    window_days: int = 0
    window_closes: str | None = Field(
        default=None, description="Fecha en que la ventana abierta se cierra y lo agrupado "
        "pasa a exigir la actualización del lock. `None` si no hay nada agrupado."
    )
    events: list[SessionAuditEvent] = Field(default_factory=list)
    by_server: list[SessionAuditServer] = Field(default_factory=list)
    action: str = Field(
        default="", description="Lo único que hay que hacer, en una frase. Vacío si no hay nada."
    )


class SessionAuditSummary(BaseModel):
    """El mismo estado, chico, para que viaje en **toda** respuesta (capa 2 del diseño)."""

    model_config = ConfigDict(extra="forbid")

    state: SessionAuditState
    alerts: int = 0
    urgent: int = 0
    grouped: int = 0
    window_closes: str | None = None
    tools: int = 0
    detail: str = ""


class ReviewMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine: str
    offline: bool = Field(description="True si ninguna llamada salió de la máquina.")
    backend: str = Field(description="Índice usado: treesitter | codeql | none.")
    model: str = ""
    model_digest: str = ""
    prompt_sha256: str = ""
    rules_sha256: str = ""
    timeout_ms: int = 0
    elapsed_ms: float = 0.0
    session_audit: SessionAuditSummary | None = Field(
        default=None,
        description="Estado del pinning por sesión. `None` cuando está apagado, que es el "
        "default: prenderlo es decisión del usuario.",
    )


class ReviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["complete", "partial"]
    review_id: str
    gate: Gate
    tiers: dict[str, TierReport] = Field(default_factory=dict)
    findings: list[ReviewFinding] = Field(default_factory=list)
    discarded: list[ReviewFinding] = Field(
        default_factory=list, description="Solo con context.include_discarded=true."
    )
    pending: Pending | None = None
    notes: list[str] = Field(
        default_factory=list,
        description="Lo que el agente tiene que saber para leer el resultado: archivos que "
        "quedaron afuera, respuestas del índice no concluyentes, tiers salteados.",
    )
    meta: ReviewMeta


class StatusResponse(BaseModel):
    """Lo que devuelve `review_status`: en qué anda el análisis profundo de una revisión.

    `known=false` no significa "no había nada": significa que este servidor ya no se acuerda de
    esa revisión (venció su TTL, o se reinició). Son dos cosas distintas y se dicen distinto.
    """

    model_config = ConfigDict(extra="forbid")

    review_id: str
    known: bool
    state: JobState | None = None
    review: ReviewResponse | None = None
    note: str = ""


# --- La regla del gate -------------------------------------------------------------------


def gate_for(findings: list[ReviewFinding], *, pending: bool = False,
             shallow: bool = False, ilegibles: int = 0) -> Gate:
    """Decide el gate a partir de los findings. Determinista, sin modelo.

    block   hay al menos un explotable de severidad alta o media
    review  hay un explotable de severidad baja, hay inciertos, o falta un tier
    pass    no hay nada que mostrar y el análisis terminó

    Ni `pending` ni `shallow` pueden dar `pass`: en los dos casos falta análisis y un `pass`
    acá se lee como permiso para commitear. Lo que cambia es **el motivo**, y no da lo mismo:

    `pending=True`   falta un tier y está corriendo. El cliente tiene que esperarlo con
                     `review_status`; el veredicto todavía puede cambiar.
    `shallow=True`   falta un tier y nadie lo pidió. No hay nada que esperar: si el cliente
                     quiere más tiene que volver a pedir con otro `depth`.

    Decirle "todavía está corriendo" a un agente cuando no corre nada lo deja esperando una
    respuesta que no va a llegar. Por eso son dos banderas y no una.

    `ilegibles` es la tercera forma de que el verde no sea verde, y la más engañosa de las
    tres: archivos del cambio que el analizador no pudo parsear. Un archivo que no parsea
    devuelve cero hallazgos, igual que un archivo limpio, así que sin esto la herramienta
    contesta "no encontré nada" cuando la verdad es "no pude mirar" (D-035).
    """
    exploitable = [f for f in findings if f.verdict == "exploitable"]
    blocking = [f for f in exploitable if f.severity in BLOCKING_SEVERITIES]
    uncertain = [f for f in findings if f.verdict == "uncertain"]

    if blocking:
        worst = min(blocking, key=lambda f: 0 if f.severity == "high" else 1)
        why = f"{len(blocking)} explotable(s) que bloquean; el más grave es {worst.cwe} en {worst.file}:{worst.line}"
        return Gate(decision="block", why=why)

    reasons = []
    if exploitable:
        reasons.append(f"{len(exploitable)} explotable(s) de severidad baja")
    if uncertain:
        reasons.append(f"{len(uncertain)} incierto(s) que necesitan ojo humano")
    if ilegibles:
        reasons.append(f"{ilegibles} archivo(s) del cambio no se pudieron parsear: ninguna "
                       "regla corrió sobre ellos")
    if pending:
        reasons.append("el análisis profundo todavía está corriendo")
    elif shallow:
        reasons.append("no se pidió el análisis profundo: ningún hallazgo está confirmado")
    if reasons:
        return Gate(decision="review", why="; ".join(reasons))

    return Gate(decision="pass", why="sin hallazgos explotables en el cambio revisado")


# --- Esquemas JSON para el agente que llama ----------------------------------------------


def review_request_schema() -> dict[str, Any]:
    return ReviewRequest.model_json_schema()


def review_response_schema() -> dict[str, Any]:
    return ReviewResponse.model_json_schema()
