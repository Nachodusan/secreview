"""Del veredicto del modelo al finding: verificación contra el código y política de
confianza. Todo determinista: el modelo propone la cadena; el código la audita.

Política de confianza (en este orden, sobre la confianza que declara el modelo):
  1. saltos que no coinciden con el código        -> tope 0.5
  2. el modelo declara un tramo faltante           -> tope 0.5
  3. trace_dataflow concluyente SIN camino entre
     la fuente y el sumidero declarados             -> tope 0.3
  4. un salto de la cadena salió de una respuesta
     complete=false, truncada, con timeout o error  -> ×0.75
     (las respuestas no concluyentes que no aportan
     saltos se mencionan en el reasoning, sin efecto)
  5. presupuesto de pasos agotado                   -> tope 0.25
  6. la línea citada como sumidero no matchea ningún
     sumidero del especialista                      -> tope 0.2
El reasoning dice cuál de estas reglas se aplicó y por qué.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from codeindex.base import norm_rel
from runner.schema import Finding, Severity
from scoring.cwe import normalize_cwe

CAP_UNVERIFIED = 0.5
CAP_MISSING_HOP = 0.5
CAP_CONTRADICTED = 0.3
FACTOR_INCOMPLETE = 0.75
CAP_BUDGET = 0.25
CAP_NOT_A_SINK = 0.2
CHAIN_TOOLS = ("find_callers", "find_callees", "trace_dataflow", "list_entrypoints", "find_symbol")


class Hop(BaseModel):
    file: str
    line: int
    expr: str = ""

    @field_validator("file")
    @classmethod
    def _file(cls, v: str) -> str:
        return norm_rel(v)


class SanitizerClaim(BaseModel):
    file: str | None = None

    @field_validator("file")
    @classmethod
    def _file(cls, v: str | None) -> str | None:
        return norm_rel(v) if v else v
    line: int | None = None
    expr: str = ""
    correct_for_sink: bool = False
    why: str = ""


class Verdict(BaseModel):
    source: Hop | None = None
    path: list[Hop] = Field(default_factory=list)
    sink: Hop
    attacker_controlled: bool
    reaches_sink: bool
    sanitizers: list[SanitizerClaim] = Field(default_factory=list)
    missing_hops: str = ""
    cwe: str = ""
    severity: Severity = "medium"
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    explanation: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = v.strip().lower()
            return {"critical": "high", "moderate": "medium", "info": "low"}.get(v, v)
        return v

    @field_validator("confidence", mode="before")
    @classmethod
    def _conf(cls, v: Any) -> Any:
        if isinstance(v, (int, float)) and 1 < v <= 100:
            return v / 100
        return v

    @property
    def vulnerable(self) -> bool:
        """La regla del modelo mental: camino fuente -> sumidero sin sanitizador correcto."""
        return self.attacker_controlled and self.reaches_sink and not any(s.correct_for_sink for s in self.sanitizers)


@dataclass
class HopCheck:
    role: str  # fuente | paso | sumidero
    hop: Hop
    ok: bool
    actual: str = ""
    note: str = ""


@dataclass
class ToolRecord:
    tool: str
    args: dict[str, Any]
    response: dict[str, Any]
    actor: str  # model | orchestrator


@dataclass
class Outcome:
    finding: Finding | None
    vulnerable: bool
    checks: list[HopCheck] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    reasoning: str = ""


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s.strip().strip("`")).replace('"', "'")


class SourceReader:
    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self._cache: dict[str, list[str] | None] = {}

    def lines(self, rel: str) -> list[str] | None:
        rel = norm_rel(rel).lstrip("/")
        if rel not in self._cache:
            p = self.repo / rel
            try:
                self._cache[rel] = p.read_text(encoding="utf-8", errors="replace").splitlines() if p.is_file() else None
            except OSError:
                self._cache[rel] = None
        return self._cache[rel]


def check_hop(reader: SourceReader, role: str, hop: Hop) -> HopCheck:
    lines = reader.lines(hop.file)
    if lines is None:
        return HopCheck(role, hop, False, note="el archivo no existe en el repo")
    if not 1 <= hop.line <= len(lines):
        return HopCheck(role, hop, False, note=f"la línea {hop.line} no existe (el archivo tiene {len(lines)})")
    actual = lines[hop.line - 1].strip()
    if not hop.expr.strip():
        return HopCheck(role, hop, False, actual, note="sin expresión citada")
    want = _norm(hop.expr)
    for delta in (0, -1, 1):
        ln = hop.line + delta
        if 1 <= ln <= len(lines) and want and want in _norm(lines[ln - 1]):
            note = "" if delta == 0 else f"coincide en la línea {ln}"
            if delta:
                hop.line = ln
            return HopCheck(role, hop, True, lines[ln - 1].strip(), note)
    # expresión reformulada: se acepta si todos sus identificadores están en la línea
    idents = [w for w in re.findall(r"[A-Za-z_]\w*", hop.expr) if len(w) > 1]
    if idents and all(re.search(rf"\b{re.escape(w)}\b", actual) for w in idents):
        return HopCheck(role, hop, True, actual, "expresión reformulada; identificadores presentes")
    return HopCheck(role, hop, False, actual, "la expresión citada no está en esa línea")


def _near(a_file: str, a_line: int, b_file: str, b_line: int, tol: int = 2) -> bool:
    return a_file.strip("./") == b_file.strip("./") and abs(a_line - b_line) <= tol


def dataflow_evidence(verdict: Verdict, tools: list[ToolRecord]) -> tuple[str, str | None]:
    """('confirmed'|'contradicted'|'none', backend)."""
    if verdict.source is None:
        return "none", None
    status, backend = "none", None
    for rec in tools:
        if rec.tool != "trace_dataflow" or rec.response.get("error"):
            continue
        paths = rec.response.get("results") or []
        for p in paths:
            steps = p.get("steps") or []
            if steps and _near(steps[0]["file"], steps[0]["line"], verdict.source.file, verdict.source.line) \
                    and _near(steps[-1]["file"], steps[-1]["line"], verdict.sink.file, verdict.sink.line):
                return "confirmed", rec.response.get("backend")
        frm, to = str(rec.args.get("from_node", "")), str(rec.args.get("to_node", ""))
        if not paths and rec.response.get("conclusive") and \
                f"{verdict.source.file}:{verdict.source.line}" in frm and f"{verdict.sink.file}:{verdict.sink.line}" in to:
            status, backend = "contradicted", rec.response.get("backend")
    return status, backend


def _locations(resp: dict[str, Any]) -> list[tuple[str, int]]:
    out = []
    for r in resp.get("results") or []:
        if "steps" in r:
            out += [(s["file"], s["line"]) for s in r.get("steps") or []]
        elif "file" in r and "line" in r:
            out.append((r["file"], r["line"]))
    return out


def incomplete_responses(tools: list[ToolRecord], chain: list[Hop] | None = None) -> tuple[list[str], list[str]]:
    """(relevantes, irrelevantes). Una respuesta no concluyente es relevante si alguno de sus
    resultados coincide con un salto de la cadena: la evidencia en la que se apoya el finding
    salió de una respuesta aproximada. Las demás (p. ej. "sin llamadores" de un handler
    decorado) no debilitan un finding positivo, pero igual se mencionan."""
    relevant, other = [], []
    for rec in tools:
        r = rec.response
        if rec.tool not in CHAIN_TOOLS:
            continue
        why = []
        if r.get("complete") is False:
            why.append("complete=false")
        if r.get("truncated"):
            why.append("truncada")
        if r.get("timed_out"):
            why.append("timeout")
        if r.get("error"):
            why.append("error")
        if why:
            args = ", ".join(f"{k}={v}" for k, v in rec.args.items())
            text = f"{rec.tool}({args}) [{r.get('backend', '?')}: {', '.join(why)}]"
            hops = chain or []
            used = any(_near(f, ln, h.file, h.line) for f, ln in _locations(r) for h in hops)
            (relevant if used or chain is None else other).append(text)
    return relevant, other


def _fmt_hop(h: Hop) -> str:
    expr = f" `{h.expr.strip()}`" if h.expr.strip() else ""
    return f"{h.file}:{h.line}{expr}"


def finalize(verdict: Verdict, *, reader: SourceReader, tools: list[ToolRecord], default_cwe: str,
             budget_exhausted: bool = False, is_sink=None) -> Outcome:
    checks = []
    if verdict.source is not None:
        checks.append(check_hop(reader, "fuente", verdict.source))
    checks += [check_hop(reader, "paso", h) for h in verdict.path]
    checks.append(check_hop(reader, "sumidero", verdict.sink))
    for san in verdict.sanitizers:
        if san.line is not None:
            checks.append(check_hop(reader, "sanitizador", Hop(file=san.file or verdict.sink.file, line=san.line,
                                                              expr=san.expr)))
    unverified = [c for c in checks if not c.ok]

    conf = verdict.confidence
    rules: list[str] = []
    if unverified:
        conf = min(conf, CAP_UNVERIFIED)
        rules.append(f"saltos no verificados contra el código: "
                     + "; ".join(f"{c.role} {c.hop.file}:{c.hop.line} ({c.note})" for c in unverified))
    if verdict.missing_hops.strip():
        conf = min(conf, CAP_MISSING_HOP)
        rules.append(f"tramo faltante declarado: {verdict.missing_hops.strip()}")
    evidence, backend = dataflow_evidence(verdict, tools)
    if evidence == "contradicted":
        conf = min(conf, CAP_CONTRADICTED)
        rules.append(f"trace_dataflow ({backend}) respondió de forma concluyente que no hay camino entre la fuente y el sumidero declarados")
    chain = ([verdict.source] if verdict.source else []) + verdict.path + [verdict.sink]
    incomplete, unrelated = incomplete_responses(tools, chain)
    if incomplete:
        conf = conf * FACTOR_INCOMPLETE
        rules.append("la cadena se apoya en respuestas no concluyentes, la confianza se reduce: "
                     + "; ".join(incomplete[:4]) + (f" (+{len(incomplete) - 4})" if len(incomplete) > 4 else ""))
    if budget_exhausted:
        conf = min(conf, CAP_BUDGET)
        rules.append("presupuesto de pasos agotado antes de cerrar la cadena")
    if is_sink is not None and not is_sink(verdict.sink.file, verdict.sink.line):
        conf = min(conf, CAP_NOT_A_SINK)
        rules.append(f"la línea citada como sumidero ({verdict.sink.file}:{verdict.sink.line}) no es un sumidero "
                     "reconocible para este especialista")

    chain = [f"fuente {_fmt_hop(verdict.source)}" if verdict.source else "fuente no identificada"]
    chain += [_fmt_hop(h) for h in verdict.path]
    parts = [f"Cadena: {chain[0]}" + "".join(f" → {c}" for c in chain[1:])
             + f" → sumidero {_fmt_hop(verdict.sink)}."]
    if verdict.sanitizers:
        parts.append("Sanitizadores: " + "; ".join(
            f"{s.file}:{s.line} `{s.expr.strip()}` ({'correcto' if s.correct_for_sink else 'NO sirve para este sumidero'}"
            + (f": {s.why.strip()}" if s.why.strip() else "") + ")" for s in verdict.sanitizers) + ".")
    else:
        parts.append("Sanitizadores: ninguno en el camino.")
    if verdict.explanation.strip():
        parts.append(verdict.explanation.strip().rstrip(".") + ".")
    parts.append({"confirmed": f"Evidencia: camino confirmado por trace_dataflow ({backend}).",
                  "contradicted": f"Evidencia: trace_dataflow ({backend}) no encontró camino.",
                  "none": "Evidencia: sin camino de trace_dataflow que una fuente y sumidero."}[evidence])
    parts.append(f"Verificación: {len(checks) - len(unverified)}/{len(checks)} saltos coinciden con el código.")
    if unrelated:
        parts.append("Respuestas no concluyentes que no aportan saltos a la cadena (sin efecto en la confianza): "
                     + "; ".join(unrelated[:3]) + ".")
    if rules:
        parts.append("Ajustes de confianza: " + " | ".join(rules) + ".")
    reasoning = " ".join(parts)

    finding = None
    if verdict.vulnerable:
        cwe = normalize_cwe(verdict.cwe) or default_cwe
        finding = Finding(file=verdict.sink.file, line=verdict.sink.line, cwe=cwe, severity=verdict.severity,
                          reasoning=reasoning, confidence=round(max(0.0, min(1.0, conf)), 2))
    return Outcome(finding, verdict.vulnerable, checks, rules, reasoning)


def partial_finding(*, sink_file: str, sink_line: int, sink_text: str, cwe: str, observed: list[str],
                    tools: list[ToolRecord], steps: int) -> Finding:
    """Presupuesto agotado con un sumidero conocido: se emite lo que hay, con confianza
    baja, sin inventar el tramo faltante."""
    incomplete, _ = incomplete_responses(tools)
    seen = " → ".join(observed) if observed else "ningún salto confirmado"
    reasoning = (f"Presupuesto de {steps} pasos agotado sin conclusión. Sumidero {sink_file}:{sink_line} "
                 f"`{sink_text.strip()}`. Observado en las herramientas: {seen}. Tramo faltante: no se pudo "
                 "establecer que el dato venga de una fuente no confiable ni descartar un sanitizador.")
    if incomplete:
        reasoning += " Respuestas no concluyentes: " + "; ".join(incomplete[:3]) + "."
    return Finding(file=sink_file, line=sink_line, cwe=cwe, severity="low", reasoning=reasoning,
                   confidence=min(CAP_BUDGET, 0.2))
