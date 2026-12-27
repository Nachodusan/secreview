"""Traza JSON de una corrida del agente: cada paso, llamada al modelo y llamada a
herramienta, en orden. Con la traza se puede reconstruir la conversación completa de
cada candidato (mensaje inicial + [salida del modelo, observación]*)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class Trace:
    def __init__(self, meta: dict[str, Any]) -> None:
        self.meta = meta
        self.events: list[dict[str, Any]] = []
        self._t0 = time.monotonic()

    def add(self, type_: str, **data: Any) -> dict[str, Any]:
        event = {"seq": len(self.events), "t": round(time.monotonic() - self._t0, 2), "type": type_, **data}
        self.events.append(event)
        return event

    def of_type(self, type_: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["type"] == type_]

    def to_dict(self) -> dict[str, Any]:
        return {"meta": self.meta, "events": self.events}

    def save(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=1, default=str), encoding="utf-8")
        return path
