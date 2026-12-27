"""De dónde sale el modelo: la máquina o un proveedor remoto. **Local por default.**

La promesa del proyecto es que el código no sale de la máquina, y un servidor MCP la pone a
prueba: lo arranca un agente, no una persona que eligió el comando. Así que el default no se
negocia y el modo remoto hay que pedirlo explícitamente por variable de entorno, que es como
se configura un servidor MCP desde Claude Code o Cursor.

    SECREVIEW_MCP_PROVIDER   local (default) | remote
    SECREVIEW_MCP_MODEL      modelo; default qwen2.5-coder:7b (local) o el del proveedor
    SECREVIEW_MCP_BASE_URL   URL del proveedor remoto, o del Ollama local si no es el de siempre
    SECREVIEW_MCP_TOKEN_ENV  qué variable tiene la clave del proveedor; default DEEPINFRA_TOKEN
    SECREVIEW_MCP_TIMEOUT    segundos por llamada al modelo; default 600

El pinning por sesión tiene la suya, y vive en `server.py` porque no es del proveedor:
    SECREVIEW_SESSION_PINNING  on | off (default). Apagado, la tool ni se registra.

Cada cliente trae su propia protección y no se les saca: `OllamaClient` se niega a hablar con
un host que no sea loopback, y `OpenAICompatClient` exige que la clave esté en el entorno (no
se acepta por parámetro, para que no termine en un archivo de configuración ni en un log).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

from runner.ollama import OllamaClient, OllamaError, RemoteHostRefused

Kind = Literal["local", "remote"]

DEFAULT_LOCAL_MODEL = "qwen2.5-coder:7b"
DEFAULT_REMOTE_MODEL = "Qwen/Qwen3-32B"


class ProviderError(RuntimeError):
    """No se pudo armar el cliente. El mensaje va al agente que llama, así que dice qué hacer."""


@dataclass(frozen=True)
class ProviderConfig:
    kind: Kind = "local"
    model: str = DEFAULT_LOCAL_MODEL
    base_url: str | None = None
    timeout: float = 600.0
    token_env: str = "DEEPINFRA_TOKEN"

    @property
    def offline(self) -> bool:
        """True si ninguna llamada sale de la máquina. Va tal cual a `meta.offline`."""
        return self.kind == "local"

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.model}"


def from_env(env: dict[str, str] | None = None) -> ProviderConfig:
    e = os.environ if env is None else env
    kind: Kind = "remote" if (e.get("SECREVIEW_MCP_PROVIDER") or "local").lower() == "remote" else "local"
    default_model = DEFAULT_REMOTE_MODEL if kind == "remote" else DEFAULT_LOCAL_MODEL
    try:
        timeout = float(e.get("SECREVIEW_MCP_TIMEOUT") or 600.0)
    except ValueError:
        timeout = 600.0
    return ProviderConfig(
        kind=kind,
        model=e.get("SECREVIEW_MCP_MODEL") or default_model,
        base_url=e.get("SECREVIEW_MCP_BASE_URL") or None,
        timeout=timeout,
        token_env=e.get("SECREVIEW_MCP_TOKEN_ENV") or "DEEPINFRA_TOKEN",
    )


def build_client(config: ProviderConfig):
    """Cliente de chat para el tier de triaje. No verifica que el modelo exista: eso cuesta una
    llamada y el tier ya sabe degradarse si falla."""
    if config.kind == "remote":
        from llm_audit.openai_compat import DEEPINFRA_URL, OpenAICompatClient
        try:
            return OpenAICompatClient(config.base_url or DEEPINFRA_URL, token_env=config.token_env,
                                      timeout=config.timeout)
        except OllamaError as exc:          # falta la clave en el entorno
            raise ProviderError(
                f"{exc}. El modo remoto se pidió con SECREVIEW_MCP_PROVIDER=remote; para volver "
                "a local, sacá esa variable.") from exc
    try:
        return OllamaClient(config.base_url, timeout=config.timeout)
    except RemoteHostRefused as exc:
        raise ProviderError(
            f"{exc}. Si de verdad querés mandar el código a otra máquina, pedilo explícito con "
            "SECREVIEW_MCP_PROVIDER=remote.") from exc
