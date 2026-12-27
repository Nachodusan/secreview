"""Paso 2: triaje por LLM de cada finding deduplicado.

El modelo recibe el finding, el código circundante (la función contenedora y las líneas
de cada salto que cita el reasoning) y los reasonings de todos los analizadores, y decide
explotable | no_explotable | incierto. Si no produce una respuesta válida después de un
reintento, el finding queda como `incierto`: una falla del modelo nunca descarta nada.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ValidationError

from runner.ollama import OllamaError
from triage.models import TriageDecision, TriagedFinding
from triage.suppress import FunctionLocator

PROMPTS_DIR = Path(__file__).with_name("prompts")

DECISION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "source_controllable": {"type": "string", "enum": ["yes", "no", "unknown"]},
        "sanitizer_matches_sink": {"type": "string", "enum": ["yes", "no", "none", "unknown"]},
        "reachable": {"type": "string", "enum": ["yes", "no", "unknown"]},
        "verdict": {"type": "string", "enum": ["explotable", "no_explotable", "incierto"]},
        "justification": {"type": "string"},
    },
    "required": ["source_controllable", "sanitizer_matches_sink", "reachable", "verdict", "justification"],
}


class _Decision(BaseModel):
    source_controllable: str
    sanitizer_matches_sink: str
    reachable: str
    verdict: str
    justification: str = ""


@dataclass(frozen=True)
class TriagePrompt:
    id: str
    sha256: str
    system: str
    user: str
    retry: str


def load_triage_prompt(ref: str = "triage_v1") -> TriagePrompt:
    path = Path(ref) if Path(ref).suffix else PROMPTS_DIR / f"{ref}.yaml"
    raw = path.read_bytes()
    data = yaml.safe_load(raw.decode("utf-8"))
    return TriagePrompt(str(data.get("id", path.stem)), hashlib.sha256(raw).hexdigest(), data["system"], data["user"],
                        data["retry"])


def _fill(t: str, values: dict[str, str]) -> str:
    for k, v in values.items():
        t = t.replace("{{" + k + "}}", v)
    return t.strip()


_HOP_RE = re.compile(r"([\w./-]+\.(?:py|js|ts|tsx|jsx|java|c|cpp|h)):(\d+)")


_PATTERN_LANGS = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}

# Familias de defectos que no necesitan un atacante que controle el dato: un tamaño mal
# calculado o un valor de rand() que desborda son defectos reales igual.
DEFECT_FAMILIES = {"memory_bounds", "integer_error", "memory_lifecycle", "null_deref", "divide_by_zero",
                   "uninitialized", "resource_leak", "resource_exhaustion", "concurrency"}

# Hecho a mostrar cuando la línea marcada NO matchea ningún sumidero de esa clase.
_NO_SINK_FACTS = {
    "shell": ("does NOT run a shell (no os.system/os.popen and no shell=True): the values are passed as separate "
              "program arguments, so they cannot inject shell syntax (;, |, &&, $()). Shell command injection is not "
              "possible at this line."),
    "hardcoded_secret": ("does not look like a credential: neither the name nor the value match password, secret, "
                         "token or API-key patterns, nor any known key format."),
    "secret_in_log": "does not write a secret-looking value to a log.",
}


class Evidence:
    """Hechos y pistas deterministas para el triaje, con el mismo conocimiento que usan los
    especialistas de la fase 3 (agent/specialists/*.yaml): qué es un sumidero de cada CWE y
    qué líneas parecen sanitizadores. No deciden: se le muestran al modelo, que juzga."""

    def __init__(self, repo: Path, locator: FunctionLocator) -> None:
        from agent.specialists import load_specialists

        self.repo = repo
        self.locator = locator
        # El catálogo completo, apagados incluidos: acá los sumideros son hechos que se le
        # muestran al modelo, no trabajo que se corre. Filtrarlos por `por_default` cambiaría
        # el comportamiento del triaje cada vez que se apaga un especialista del agente, y
        # los números del triaje están publicados.
        self.sinks = [sink for spec in load_specialists(incluir_apagados=True) for sink in spec.sinks]

    def _classes(self, cwe: str):
        from scoring.cwe import normalize_cwe, same_family

        n = normalize_cwe(cwe)
        return [s for s in self.sinks if n and same_family(s.cwe, n)]

    def collect(self, f: TriagedFinding) -> tuple[list[str], list[tuple[int, str]]]:
        classes = self._classes(f.cwe)
        if not classes:
            return [], []
        try:
            lines = (self.repo / f.file).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return [], []
        facts: list[str] = []
        # el grupo puede traer varias líneas (p. ej. 58 y 61): el sumidero puede ser la última
        flagged = sorted({o.line for o in f.origins if o.file == f.file} | {f.line})
        near = [ln for x in flagged for ln in (x - 1, x, x + 1) if 1 <= ln <= len(lines)]
        # Los patrones de sumidero de los especialistas cubren Python/JS/TS. En otros lenguajes
        # (Java, C) que la línea no matchee NO prueba nada: afirmarlo como hecho le hizo
        # descartar al modelo inyecciones reales (Runtime.exec, executeUpdate, Class.forName).
        covered = Path(f.file).suffix in _PATTERN_LANGS
        if covered and near and not any(c.matches_at(lines, ln - 1) for c in classes for ln in near):
            names = {c.name for c in classes}
            text = next((t for cls, t in _NO_SINK_FACTS.items() if cls in names), None)
            if text is None:
                text = (f"does not contain a known {', '.join(sorted(names))} operation for {f.cwe}: check whether "
                        "this line really interprets attacker data.")
            facts.append(f"{f.file}:{f.line} {text}")
        scope = self.locator.scope_at(f.file, f.line)
        start = scope.start if scope else max(1, f.line - 15)
        last = max(flagged)
        hints = [(ln, lines[ln - 1].strip()) for ln in range(start, min(last, len(lines)) + 1)
                 if any(c.sanitizer_in(lines[ln - 1]) for c in classes)]
        return facts, hints


class CodeContext:
    """Código que ve el modelo: la función que contiene el finding (hasta `max_lines`) y
    unas líneas alrededor de cada salto archivo:línea que cita el reasoning."""

    def __init__(self, repo: Path, max_lines: int = 70, hop_radius: int = 2, max_hops: int = 5) -> None:
        self.repo = repo
        self.locator = FunctionLocator(repo)
        self.evidence = Evidence(repo, self.locator)
        self.max_lines = max_lines
        self.hop_radius = hop_radius
        self.max_hops = max_hops

    def _lines(self, rel: str) -> list[str]:
        try:
            return (self.repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []

    def _block(self, rel: str, start: int, end: int, mark: int | None = None) -> str:
        lines = self._lines(rel)
        start, end = max(1, start), min(len(lines), end)
        body = "\n".join(f"{'>' if i == mark else ' '}{i:>5} | {lines[i - 1]}" for i in range(start, end + 1))
        return f"### {rel} (lines {start}-{end})\n{body}"

    def render(self, f: TriagedFinding) -> str:
        blocks: list[str] = []
        scope = self.locator.scope_at(f.file, f.line)
        if scope is not None and scope.end - scope.start + 1 <= self.max_lines:
            start, end = scope.start, scope.end
        else:
            start, end = f.line - self.max_lines // 3, f.line + self.max_lines // 3
        blocks.append(self._block(f.file, start, end, mark=f.line))
        seen = {(f.file, ln) for ln in range(start, end + 1)}
        hops: list[tuple[str, int]] = []
        for o in f.origins:
            for file, ln in _HOP_RE.findall(o.reasoning):
                if (file, int(ln)) not in seen and (file, int(ln)) not in hops and (self.repo / file).is_file():
                    hops.append((file, int(ln)))
        for file, ln in hops[: self.max_hops]:
            blocks.append(self._block(file, ln - self.hop_radius, ln + self.hop_radius, mark=ln))
            seen |= {(file, x) for x in range(ln - self.hop_radius, ln + self.hop_radius + 1)}
        return "\n\n".join(blocks)


def reconcile(d: _Decision, family: str = "") -> tuple[str, str]:
    """Coherencia entre el veredicto y las respuestas parciales. Solo mira las respuestas
    negativas decisivas (fuente no controlable, sanitizador correcto, camino inalcanzable) y
    nunca sube nada a explotable:
      - dijo incierto pero una respuesta parcial lo resuelve   -> no_explotable
      (para defectos de memoria/aritmética, "fuente no controlable" no cuenta: ver DEFECT_FAMILIES)
      - dijo explotable pero identificó un sanitizador correcto  -> no_explotable (local y visible)
      - dijo explotable pero la fuente o el camino lo contradicen -> incierto (a revisión manual:
        depende de contexto global; ante la duda no se descarta, para no perder un real)"""
    defect = family in DEFECT_FAMILIES
    negative = [name for name, bad in (("fuente no controlable", d.source_controllable == "no" and not defect),
                                       ("sanitizador correcto para el sumidero", d.sanitizer_matches_sink == "yes"),
                                       ("camino no alcanzable", d.reachable == "no")) if bad]
    if not negative:
        return d.verdict, ""
    if d.verdict == "incierto":
        return "no_explotable", f"veredicto derivado de las respuestas parciales ({', '.join(negative)})"
    if d.verdict == "explotable":
        if d.sanitizer_matches_sink == "yes":
            # el sanitizador es local y está a la vista en el código mostrado: se le cree a la
            # respuesta parcial antes que a la etiqueta final (el sesgo de estos modelos es decir
            # "explotable")
            return "no_explotable", "el modelo dijo explotable pero identificó un sanitizador correcto para el sumidero"
        return "incierto", f"el modelo dijo explotable pero respondió {', '.join(negative)}: contradictorio"
    return d.verdict, ""


def triage_one(f: TriagedFinding, *, client, model: str, prompt: TriagePrompt, context: CodeContext,
               options: dict[str, Any], keep_alive: str = "10m") -> TriageDecision:
    reasoning = "\n".join(f"  [{o.analyzer}] {o.file}:{o.line} {o.cwe}: {o.reasoning}" for o in f.origins)
    facts, hints = context.evidence.collect(f)
    extra = ""
    if facts:
        extra += "\n\nFACTS (checked by code):\n" + "\n".join(f"- {x}" for x in facts)
    if hints:
        extra += ("\n\nPOSSIBLE SANITIZERS before the flagged line (found by pattern; YOU must judge whether each is "
                  "correct for this sink):\n" + "\n".join(f"- {f.file}:{ln}: {txt}" for ln, txt in hints))
    messages = [
        {"role": "system", "content": prompt.system.strip()},
        {"role": "user", "content": _fill(prompt.user, {
            "file": f.file, "line": str(f.line), "cwe": f.cwe, "family": f.family, "severity": f.severity,
            "analyzers": ", ".join(f.analyzers), "reasoning": reasoning, "code": context.render(f)}) + extra},
    ]
    critic_done = False
    total_ms = 0.0
    ptok = ctok = 0
    raw = ""
    error = "sin respuesta"
    calls = 0
    invalid_tries = 0
    while invalid_tries < 2:
        try:
            r = client.chat(model, messages, options=options, format=DECISION_SCHEMA, keep_alive=keep_alive)
        except OllamaError as exc:
            error = str(exc)
            break
        calls += 1
        total_ms += r.total_duration_ms
        ptok += r.prompt_eval_count
        ctok += r.eval_count
        raw = r.content
        try:
            d = _Decision.model_validate(json.loads(raw))
            if d.verdict not in ("explotable", "no_explotable", "incierto"):
                raise ValueError(f"veredicto inválido {d.verdict!r}")
        except (json.JSONDecodeError, ValidationError, ValueError) as exc:
            invalid_tries += 1
            error = str(exc)[:200]
            messages = messages + [{"role": "assistant", "content": raw},
                                   {"role": "user", "content": _fill(prompt.retry, {"error": error})}]
            continue
        # crítico, una vez: "explotable" contra un hecho verificado por código, o "sin sanitizador"
        # habiendo líneas con pinta de sanitizador
        unjudged = hints and d.sanitizer_matches_sink in ("none", "unknown")
        if d.verdict == "explotable" and (facts or unjudged) and not critic_done:
            critic_done = True
            parts = []
            if facts:
                parts.append("Your verdict contradicts facts checked by code:\n" + "\n".join(f"- {x}" for x in facts))
            if unjudged:
                parts.append("You answered that there is no sanitizer, but these lines look like sanitizers on the way "
                             "to the sink:\n" + "\n".join(f"- {f.file}:{ln}: {txt}" for ln, txt in hints)
                             + "\nJudge each one: is it correct FOR THIS SINK?")
            parts.append("Re-evaluate and answer again with the JSON.")
            messages = messages + [{"role": "assistant", "content": raw}, {"role": "user", "content": "\n\n".join(parts)}]
            continue
        verdict, note = reconcile(d, f.family)
        return TriageDecision(verdict=verdict, source_controllable=d.source_controllable,  # type: ignore[arg-type]
                              sanitizer_matches_sink=d.sanitizer_matches_sink, reachable=d.reachable,
                              justification=d.justification.strip(), raw_output=raw, attempts=calls,
                              model_verdict=d.verdict if verdict != d.verdict else "", verdict_note=note,
                              duration_ms=total_ms, prompt_tokens=ptok, completion_tokens=ctok)
    return TriageDecision(verdict="incierto", valid_output=False, raw_output=raw, attempts=max(calls, 1),
                          justification=f"el triaje no produjo una respuesta válida ({error}); queda como incierto",
                          duration_ms=total_ms, prompt_tokens=ptok, completion_tokens=ctok)
