"""Llamadas al modelo local con protocolo de acciones JSON y cortocircuito de costo."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Protocol

from agent.trace import Trace
from codeindex.tools import TOOL_NAMES
from runner.ollama import ChatResult

ACTIONS = [*TOOL_NAMES, "conclude"]

# Decodificación restringida: el modelo no puede devolver algo que no sea una acción.
ACTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string", "enum": ACTIONS},
        "args": {"type": "object"},
    },
    "required": ["thought", "action", "args"],
}


class CostLimitReached(RuntimeError):
    """Se alcanzó el límite global de llamadas al modelo para este PR."""


class ChatClient(Protocol):
    def chat(self, model: str, messages: list[dict[str, str]], *, options: dict[str, Any],
             format: str | dict | None = None, keep_alive: str | None = None) -> ChatResult: ...


def conversation_hash(messages: list[dict[str, str]]) -> str:
    h = hashlib.sha256()
    for m in messages:
        h.update(m["role"].encode() + b"\x00" + m["content"].encode() + b"\x01")
    return h.hexdigest()


class AgentLLM:
    def __init__(self, client: ChatClient, model: str, trace: Trace, *, temperature: float = 0.0, seed: int = 42,
                 num_ctx: int = 16384, num_predict: int = 900, max_calls: int = 60, keep_alive: str = "10m") -> None:
        self.client = client
        self.model = model
        self.trace = trace
        self.options = {"temperature": temperature, "seed": seed, "num_ctx": num_ctx, "num_predict": num_predict}
        self.max_calls = max_calls
        self.keep_alive = keep_alive
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0

    def act(self, messages: list[dict[str, str]], *, candidate: str, step: int) -> tuple[dict[str, Any] | None, str]:
        """Devuelve (acción, salida cruda). acción=None si la salida no es una acción válida."""
        if self.calls >= self.max_calls:
            raise CostLimitReached(f"límite de {self.max_calls} llamadas al modelo por PR")
        self.calls += 1
        r = self.client.chat(self.model, messages, options=self.options, format=ACTION_SCHEMA,
                             keep_alive=self.keep_alive)
        self.prompt_tokens += r.prompt_eval_count
        self.completion_tokens += r.eval_count
        action: dict[str, Any] | None = None
        error = None
        try:
            parsed = json.loads(r.content)
            if not isinstance(parsed, dict) or parsed.get("action") not in ACTIONS:
                error = "la salida no es una acción válida"
            else:
                action = {"thought": str(parsed.get("thought", "")), "action": parsed["action"],
                          "args": parsed.get("args") if isinstance(parsed.get("args"), dict) else {}}
        except json.JSONDecodeError as exc:
            error = f"JSON inválido: {exc.msg}"
        self.trace.add("llm_call", candidate=candidate, step=step, n=self.calls,
                       conversation_sha256=conversation_hash(messages), prompt_tokens=r.prompt_eval_count,
                       completion_tokens=r.eval_count, duration_ms=r.total_duration_ms, done_reason=r.done_reason,
                       raw_output=r.content, parsed_action=action["action"] if action else None, error=error,
                       context_saturated=r.prompt_eval_count + r.eval_count >= self.options["num_ctx"])
        return action, r.content
