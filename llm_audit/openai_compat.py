"""Cliente para APIs compatibles con OpenAI (DeepInfra) con la misma interfaz que runner.ollama.OllamaClient
(chat / model_info / version / close), así el pipeline no cambia. Es transporte: no entra en los hashes
de los perfiles (config.py).

- La clave sale SOLO de la variable de entorno (DEEPINFRA_TOKEN por defecto). No se escribe en ningún
  archivo ni log, y los mensajes de error nunca incluyen encabezados.
- Límites de pedidos (429) y errores transitorios (5xx, red): reintentos con backoff exponencial y
  respeto de Retry-After.
- Razonamiento (Qwen3 "thinking"): el veredicto se parsea SOLO de la respuesta final. El razonamiento
  (campo reasoning_content o bloque <think>...</think>) se guarda aparte y nunca llega al parser.
- Cada llamada queda en <log_dir>/api_calls.jsonl: modelo exacto, fecha, parámetros, tokens, costo,
  razonamiento y respuesta completos. El mismo archivo sirve de caché para reanudar una corrida cortada
  sin volver a pagar las llamadas ya hechas (la caché es por directorio de corrida, así dos corridas
  independientes del mismo modelo no se mezclan).
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from runner.ollama import ChatResult, ModelInfo, OllamaError

DEEPINFRA_URL = "https://api.deepinfra.com/v1/openai"
_THINK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL)


class RunMustStop(RuntimeError):
    """Saldo agotado, clave inválida o tope de gasto alcanzado. NO es una OllamaError a propósito: si lo
    fuera, el pipeline marcaría el candidato NEEDS_REVIEW y seguiría, ensuciando los resultados. Así la
    corrida se detiene y se retoma desde api_calls.jsonl cuando se resuelva."""


@dataclass
class Pricing:
    """USD por millón de tokens. Solo se usa si la API no devuelve el costo estimado."""
    input_per_m: float | None = None
    output_per_m: float | None = None


def split_reasoning(content: str, reasoning_field: str | None) -> tuple[str, str]:
    """(respuesta_final, razonamiento). Saca los bloques <think> del contenido; si el bloque quedó
    sin cerrar (salida cortada), todo es razonamiento y la respuesta final queda vacía."""
    reasoning = [reasoning_field] if reasoning_field else []
    reasoning += _THINK_RE.findall(content)
    final = _THINK_RE.sub("", content)
    if "<think>" in final:  # bloque abierto sin cerrar
        head, _, tail = final.partition("<think>")
        reasoning.append(tail)
        final = head
    return final.strip(), "\n".join(r.strip() for r in reasoning if r and r.strip())


class OpenAICompatClient:
    def __init__(self, base_url: str = DEEPINFRA_URL, *, token_env: str = "DEEPINFRA_TOKEN",
                 log_dir: Path | None = None, thinking: bool = True, max_tokens: int = 8192,
                 timeout: float = 900.0, max_retries: int = 8, pricing: Pricing | None = None,
                 provider: str = "deepinfra", transport: httpx.BaseTransport | None = None,
                 sleep=time.sleep, max_cost_usd: float | None = None) -> None:
        token = os.environ.get(token_env)
        if not token:
            raise OllamaError(f"falta la variable de entorno {token_env} con la clave de la API")
        self.base_url = base_url.rstrip("/")
        self.provider = provider
        self.thinking = thinking
        self.max_tokens = max_tokens
        self.max_retries = max_retries
        self.pricing = pricing or Pricing()
        self.deadline = timeout + 120  # lo usa transport.chat_with_deadline
        self._sleep = sleep
        self.max_cost_usd = max_cost_usd
        self._http = httpx.Client(base_url=self.base_url, timeout=httpx.Timeout(timeout, connect=20.0),
                                  headers={"Authorization": f"Bearer {token}"}, transport=transport)
        self.log_path = (log_dir / "api_calls.jsonl") if log_dir else None
        self._lock = threading.Lock()
        self._cache: dict[str, dict] = {}
        if self.log_path and self.log_path.exists():
            for line in self.log_path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                if rec.get("ok"):
                    self._cache[rec["request_sha256"]] = rec
        self.totals = {"calls": 0, "cached": 0, "prompt_tokens": 0, "completion_tokens": 0, "cost_usd": 0.0}

    def close(self) -> None:
        self._http.close()

    # -- interfaz de OllamaClient ------------------------------------------------------------
    def version(self) -> str | None:
        return None

    def model_info(self, model: str) -> ModelInfo:
        try:
            r = self._http.get("/models")
            ids = {m.get("id") for m in r.json().get("data", [])} if r.status_code == 200 else set()
        except httpx.HTTPError:
            ids = set()
        if ids and model not in ids:
            raise OllamaError(f"el modelo {model!r} no aparece en {self.provider}")
        return ModelInfo(name=model, digest=None, context_length=None, ollama_version=None,
                         details={"provider": self.provider, "base_url": self.base_url, "thinking": self.thinking,
                                  "max_tokens": self.max_tokens})

    def _payload(self, model: str, messages: list[dict], options: dict) -> dict:
        body: dict[str, Any] = {"model": model, "messages": messages, "temperature": options.get("temperature", 0.1),
                                "seed": options.get("seed", 42), "max_tokens": self.max_tokens, "stream": False}
        # Qwen3: el modo de razonamiento se controla con el chat template, no tocando el prompt.
        body["chat_template_kwargs"] = {"enable_thinking": bool(self.thinking)}
        return body

    def chat(self, model: str, messages: list[dict[str, str]], *, options: dict[str, Any],
             format: str | dict | None = None, keep_alive: str | None = None) -> ChatResult:
        body = self._payload(model, messages, options)
        req_sha = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        with self._lock:
            hit = self._cache.get(req_sha)
        if hit is not None:
            self.totals["cached"] += 1
            return self._result(hit, cached=True)
        if self.max_cost_usd is not None and self.totals["cost_usd"] >= self.max_cost_usd:
            raise RunMustStop(f"se alcanzó el tope de gasto de esta ejecución (US${self.max_cost_usd:.2f})")
        t0 = time.perf_counter()
        data = self._post_with_retries(body)
        wall = (time.perf_counter() - t0) * 1000
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        final, reasoning = split_reasoning(msg.get("content") or "", msg.get("reasoning_content"))
        usage = data.get("usage") or {}
        cost = usage.get("estimated_cost")
        if cost is None and self.pricing.input_per_m is not None and self.pricing.output_per_m is not None:
            cost = (usage.get("prompt_tokens", 0) * self.pricing.input_per_m
                    + usage.get("completion_tokens", 0) * self.pricing.output_per_m) / 1e6
        rec = {
            "ok": True, "request_sha256": req_sha, "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "provider": self.provider, "model_requested": model, "model_returned": data.get("model"),
            "params": {k: body[k] for k in ("temperature", "seed", "max_tokens")} | {"thinking": self.thinking},
            "prompt_tokens": usage.get("prompt_tokens", 0), "completion_tokens": usage.get("completion_tokens", 0),
            "reasoning_tokens": (usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
            "cost_usd": cost, "finish_reason": choice.get("finish_reason"), "wall_ms": round(wall, 1),
            "reasoning": reasoning, "final": final, "raw_content": msg.get("content") or "",
            "messages_sha256": hashlib.sha256(json.dumps(messages, sort_keys=True).encode()).hexdigest(),
        }
        self._log(rec)
        with self._lock:
            self._cache[req_sha] = rec
        return self._result(rec, cached=False)

    # -- internos ----------------------------------------------------------------------------
    def _post_with_retries(self, body: dict) -> dict:
        delay = 2.0
        last = ""
        for attempt in range(self.max_retries + 1):
            try:
                r = self._http.post("/chat/completions", json=body)
            except httpx.HTTPError as exc:  # red / timeout: transitorio
                last = f"{type(exc).__name__}"
            else:
                if r.status_code == 200:
                    return r.json()
                last = f"HTTP {r.status_code}: {r.text[:300]}"
                if r.status_code in (401, 402, 403):
                    raise RunMustStop(f"{self.provider}: la cuenta no puede seguir (saldo o clave): {last}")
                if r.status_code not in (408, 409, 425, 429, 500, 502, 503, 504):
                    raise OllamaError(f"{self.provider} rechazó el pedido ({last})")
                retry_after = r.headers.get("retry-after")
                if retry_after and retry_after.replace(".", "", 1).isdigit():
                    delay = max(delay, float(retry_after))
            if attempt == self.max_retries:
                break
            self._sleep(delay + random.uniform(0, delay / 4))
            delay = min(delay * 2, 120.0)
        raise OllamaError(f"{self.provider} no respondió bien tras {self.max_retries} reintentos ({last})")

    def _log(self, rec: dict) -> None:
        t = self.totals
        t["calls"] += 1
        t["prompt_tokens"] += rec["prompt_tokens"] or 0
        t["completion_tokens"] += rec["completion_tokens"] or 0
        t["cost_usd"] += rec["cost_usd"] or 0.0
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock, self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    @staticmethod
    def _result(rec: dict, *, cached: bool) -> ChatResult:
        # content = SOLO la respuesta final: es lo que ve el parser del veredicto.
        return ChatResult(content=rec["final"], done_reason=rec.get("finish_reason"),
                          prompt_eval_count=rec.get("prompt_tokens") or 0, eval_count=rec.get("completion_tokens") or 0,
                          total_duration_ms=rec.get("wall_ms", 0.0), load_duration_ms=0.0, prompt_eval_duration_ms=0.0,
                          eval_duration_ms=0.0, wall_ms=0.0 if cached else rec.get("wall_ms", 0.0),
                          raw={"cached": cached, "cost_usd": rec.get("cost_usd"), "request_sha256": rec["request_sha256"]})
