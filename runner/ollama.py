"""Cliente mínimo de Ollama, solo contra loopback.

El código analizado nunca puede salir de la máquina, así que el cliente se niega a
hablar con cualquier host que no sea localhost/127.0.0.1/::1, salvo que se pida
explícitamente con allow_remote=True.
"""

from __future__ import annotations

import ipaddress
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_BASE_URL = "http://localhost:11434"


class OllamaError(RuntimeError):
    """Error de transporte o de API. No es un error de parseo del modelo."""


class RemoteHostRefused(ValueError):
    pass


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def resolve_base_url(base_url: str | None, *, allow_remote: bool = False) -> str:
    url = base_url or os.environ.get("OLLAMA_HOST") or DEFAULT_BASE_URL
    if "://" not in url:
        url = "http://" + url
    host = urlparse(url).hostname or ""
    if not allow_remote and not _is_loopback(host):
        raise RemoteHostRefused(
            f"Ollama apunta a {host!r}, que no es loopback. El código no puede salir de la "
            "máquina; si de verdad querés un host remoto, pasá allow_remote=True."
        )
    return url.rstrip("/")


@dataclass
class ChatResult:
    content: str
    done_reason: str | None
    prompt_eval_count: int
    eval_count: int
    total_duration_ms: float
    load_duration_ms: float
    prompt_eval_duration_ms: float
    eval_duration_ms: float
    wall_ms: float
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelInfo:
    name: str
    digest: str | None
    details: dict[str, Any]
    context_length: int | None
    ollama_version: str | None


def _ns_to_ms(v: Any) -> float:
    return round(float(v or 0) / 1e6, 1)


class OllamaClient:
    def __init__(self, base_url: str | None = None, *, timeout: float = 600.0, allow_remote: bool = False) -> None:
        self.base_url = resolve_base_url(base_url, allow_remote=allow_remote)
        self._http = httpx.Client(base_url=self.base_url, timeout=httpx.Timeout(timeout, connect=10.0))

    def close(self) -> None:
        self._http.close()

    def _request(self, method: str, path: str, **kw: Any) -> dict[str, Any]:
        try:
            r = self._http.request(method, path, **kw)
        except httpx.TimeoutException as exc:
            raise OllamaError(f"timeout hablando con Ollama ({path}): {exc}") from exc
        except httpx.HTTPError as exc:
            raise OllamaError(f"no se pudo hablar con Ollama en {self.base_url} ({path}): {exc}") from exc
        if r.status_code >= 400:
            raise OllamaError(f"Ollama devolvió {r.status_code} en {path}: {r.text[:500]}")
        return r.json()

    def version(self) -> str | None:
        try:
            return self._request("GET", "/api/version").get("version")
        except OllamaError:
            return None

    def model_info(self, model: str) -> ModelInfo:
        tags = self._request("GET", "/api/tags").get("models", [])
        entry = next((m for m in tags if m.get("name") == model or m.get("model") == model), None)
        if entry is None:
            available = ", ".join(sorted(m.get("name", "?") for m in tags))
            raise OllamaError(f"el modelo {model!r} no está en Ollama. Disponibles: {available}")
        show = self._request("POST", "/api/show", json={"model": model})
        ctx = None
        for k, v in (show.get("model_info") or {}).items():
            if k.endswith(".context_length"):
                ctx = int(v)
        return ModelInfo(
            name=model,
            digest=entry.get("digest"),
            details=entry.get("details") or show.get("details") or {},
            context_length=ctx,
            ollama_version=self.version(),
        )

    def chat(self, model: str, messages: list[dict[str, str]], *, options: dict[str, Any],
             format: str | dict | None = None, keep_alive: str | None = "10m",
             think: bool | None = None) -> ChatResult:
        """`think=False` apaga el razonamiento de un modelo que piensa.

        Hace falta porque `num_predict` cuenta **todos** los tokens generados, los del
        pensamiento incluidos: con un presupuesto chico, un modelo que piensa se lo gasta
        entero y `message.content` llega **vacío**. Pasó con `qwen3:8b` el 2026-12-09, en
        748 de 795 casos, y el número que salió no era del modelo sino del arnés
        (`results/pilar2/modelo_semantico.md`). Se manda sólo si se pide: un modelo que no
        piensa puede rechazar el campo.
        """
        payload: dict[str, Any] = {"model": model, "messages": messages, "stream": False, "options": options}
        if format is not None:
            payload["format"] = format
        if think is not None:
            payload["think"] = think
        if keep_alive is not None:
            payload["keep_alive"] = keep_alive
        t0 = time.perf_counter()
        data = self._request("POST", "/api/chat", json=payload)
        wall = (time.perf_counter() - t0) * 1000
        msg = data.get("message") or {}
        return ChatResult(
            content=msg.get("content", ""),
            done_reason=data.get("done_reason"),
            prompt_eval_count=int(data.get("prompt_eval_count") or 0),
            eval_count=int(data.get("eval_count") or 0),
            total_duration_ms=_ns_to_ms(data.get("total_duration")),
            load_duration_ms=_ns_to_ms(data.get("load_duration")),
            prompt_eval_duration_ms=_ns_to_ms(data.get("prompt_eval_duration")),
            eval_duration_ms=_ns_to_ms(data.get("eval_duration")),
            wall_ms=round(wall, 1),
            raw={k: v for k, v in data.items() if k != "message"},
        )
