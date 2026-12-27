"""Caché en disco de salidas del modelo.

Clave = (modelo + digest exacto, hash de los mensajes renderizados, opciones que
afectan la salida). Los mensajes renderizados incluyen la plantilla del prompt y el
contenido del caso, así que la clave cubre (modelo, hash del prompt, hash del caso) y
además cualquier cambio de num_ctx, seed, json_mode, etc., que si no quedaría
reutilizando resultados viejos sin avisar.

Solo se cachean llamados completos (ok, ok_retry, parse_error). Un call_error (Ollama
caído, timeout) no se cachea: reintentar la corrida lo vuelve a intentar.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from runner.records import ModelOutput

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / ".cache" / "model_outputs"


def cache_key(*, model: str, digest: str | None, messages_hash: str, options: dict[str, Any],
              json_mode: str, lenient_parse: bool, retry_template_sha: str) -> str:
    payload = {
        "model": model,
        "digest": digest,
        "messages": messages_hash,
        "options": options,
        "json_mode": json_mode,
        "lenient_parse": lenient_parse,
        "prompt_sha": retry_template_sha,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class OutputCache:
    def __init__(self, root: Path = DEFAULT_CACHE_DIR) -> None:
        self.root = root

    def _path(self, key: str) -> Path:
        return self.root / key[:2] / f"{key}.json"

    def get(self, key: str) -> ModelOutput | None:
        p = self._path(key)
        if not p.exists():
            return None
        try:
            return ModelOutput.model_validate_json(p.read_text(encoding="utf-8"))
        except ValueError:
            return None  # entrada corrupta: se recalcula

    def put(self, key: str, output: ModelOutput) -> None:
        if output.status == "call_error":
            return
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(output.model_dump_json())
        os.replace(tmp, p)
