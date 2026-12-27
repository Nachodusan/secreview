"""Paso 3 y 4: llamada a Ollama con el system prompt y validación de la respuesta.

Temperatura 0.1 y formato JSON. Si la respuesta no valida contra AuditVerdict se reintenta
hasta 2 veces con un mensaje de corrección; si sigue fallando (o Ollama no responde), el
candidato queda NEEDS_REVIEW. Nunca se descarta un candidato porque el modelo falló.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from llm_audit.candidates import Candidate
from llm_audit.context import AuditContext
from llm_audit.prompt import RETRY_MESSAGE, USER_TEMPLATE, system_prompt
from llm_audit.transport import chat_with_deadline
from llm_audit.schema import AuditVerdict, location_in_input, parse_verdict
from runner.ollama import OllamaError
from runner.records import Attempt

DEFAULT_MODEL = "qwen2.5-coder:14b"
MAX_RETRIES = 2


def default_options(num_ctx: int = 8192) -> dict[str, Any]:
    return {"temperature": 0.1, "seed": 42, "num_ctx": num_ctx, "num_predict": 1024}


@dataclass
class AuditResult:
    verdict: AuditVerdict
    valid_output: bool
    attempts: list[Attempt] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    model_verdict: str | None = None  # lo que dijo el modelo, si el veredicto final se ajustó


def build_messages(c: Candidate, ctx: AuditContext, profile=None) -> list[dict[str, str]]:
    notes = ""
    if ctx.notes:
        notes = "\nContext notes (from the code index):\n" + "\n".join(f"- {n}" for n in ctx.notes)
    user = USER_TEMPLATE.format(rules=ctx.rules, location=f"{c.file}:{c.line}", code=ctx.code, notes=notes)
    return [{"role": "system", "content": system_prompt(profile)}, {"role": "user", "content": user}]


def _fallback(c: Candidate, why: str) -> AuditVerdict:
    return AuditVerdict.model_validate({
        "verdict": "NEEDS_REVIEW", "class": c.llm_class, "cwe": c.cwe,
        "severity": c.severity if c.severity in ("critical", "high", "medium", "low") else "medium",
        "confidence": 0.0, "location": f"{c.file}:{c.line}", "source": "", "sink": "", "data_flow": "",
        "attack_scenario": "", "poc_input": None, "fix": "", "missing_context": why})


def audit_one(c: Candidate, ctx: AuditContext, *, client, model: str = DEFAULT_MODEL,
              options: dict[str, Any] | None = None, max_retries: int = MAX_RETRIES,
              keep_alive: str = "10m", profile=None) -> AuditResult:
    options = options or default_options()
    messages = build_messages(c, ctx, profile)
    attempts: list[Attempt] = []
    error = "sin respuesta"
    for _ in range(max_retries + 1):
        try:
            r = chat_with_deadline(client, model, messages, options, keep_alive)
        except OllamaError as exc:
            return AuditResult(verdict=_fallback(c, f"Ollama call failed: {exc}"), valid_output=False,
                               attempts=attempts, notes=[f"call_error: {exc}"])
        parsed = parse_verdict(r.content)
        attempts.append(Attempt(raw_output=r.content, done_reason=r.done_reason, prompt_tokens=r.prompt_eval_count,
                                completion_tokens=r.eval_count, total_duration_ms=r.total_duration_ms,
                                load_duration_ms=r.load_duration_ms, prompt_eval_duration_ms=r.prompt_eval_duration_ms,
                                eval_duration_ms=r.eval_duration_ms, wall_ms=r.wall_ms, parse_ok=parsed.ok,
                                parse_mode=parsed.mode, parse_error=parsed.error))
        if parsed.ok and parsed.verdict is not None:
            v = parsed.verdict
            notes = list(parsed.notes)
            model_verdict = None
            if not location_in_input(v.location, ctx.shown):
                notes.append(f"location {v.location!r} is not a line shown to the model")
                if v.verdict == "VULNERABLE":
                    model_verdict = v.verdict
                    v = v.model_copy(update={"verdict": "NEEDS_REVIEW"})
                    notes.append("VULNERABLE -> NEEDS_REVIEW: the model cited a location that was not in the input")
            return AuditResult(verdict=v, valid_output=True, attempts=attempts, notes=notes,
                               model_verdict=model_verdict)
        error = parsed.error or "respuesta inválida"
        messages = messages + [{"role": "assistant", "content": r.content},
                               {"role": "user", "content": RETRY_MESSAGE.format(error=error)}]
    return AuditResult(verdict=_fallback(c, f"the model did not return valid JSON after {max_retries} retries: {error}"),
                       valid_output=False, attempts=attempts,
                       notes=[f"parse_error tras {len(attempts)} intentos: {error}"])
