"""Perfiles de especialistas (agent/specialists/*.yaml).

Cada especialista tiene su prompt, sus sumideros (con los sanitizadores que valen para
cada uno) y su presupuesto de pasos. Se pueden agregar especialistas nuevos dejando un
YAML en ese directorio (o pasando --specialists-dir), sin tocar código.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

SPECIALISTS_DIR = Path(__file__).with_name("specialists")


class SinkClass(BaseModel):
    name: str = Field(alias="clase")
    cwe: str
    severity: str = Field(default="high", alias="severidad")
    patterns: list[str] = Field(alias="patrones")
    sanitizers: str = Field(default="", alias="sanitizadores")
    sanitizer_patterns: list[str] = Field(default_factory=list, alias="sanitizadores_patrones")

    model_config = {"populate_by_name": True}

    def matches(self, text: str) -> bool:
        return any(re.search(p, text) for p in self.patterns)

    def matches_at(self, lines: list[str], idx: int, window: int = 6) -> bool:
        """¿Empieza un sumidero en lines[idx]? Mira hasta `window` líneas más para llamadas
        partidas en varias líneas, pero el match tiene que arrancar en la línea idx."""
        if not 0 <= idx < len(lines):
            return False
        first = lines[idx]
        text = "\n".join(lines[idx: idx + 1 + window])
        for p in self.patterns:
            m = re.search(p, text)
            if m and m.start() < max(1, len(first)):
                return True
        return False

    def sanitizer_in(self, text: str) -> bool:
        return any(re.search(p, text) for p in self.sanitizer_patterns)


class Specialist(BaseModel):
    id: str
    name: str = Field(alias="nombre")
    max_steps: int = 15
    entrypoints: list[str] = Field(default_factory=list)
    sinks: list[SinkClass]
    prompt: str
    # Un especialista con `por_default: false` existe, se puede pedir por nombre y se mide
    # igual, pero no corre en una revisión normal. Es para los que están medidos y no rinden:
    # el YAML queda, con el número que lo apagó al lado, en vez de desaparecer del repo.
    by_default: bool = Field(default=True, alias="por_default")
    sha256: str = ""
    path: str = ""

    model_config = {"populate_by_name": True}

    def sink_classes(self) -> dict[str, SinkClass]:
        return {s.name: s for s in self.sinks}

    def sanitizer_table(self) -> str:
        return "\n".join(f"- {s.name} ({s.cwe}): {s.sanitizers}" for s in self.sinks if s.sanitizers)


def load_specialists(directory: Path | None = None, only: list[str] | None = None, *,
                     incluir_apagados: bool = False) -> list[Specialist]:
    """Los especialistas que corresponde cargar.

    Sin `only`, los que están prendidos por default. Con `only`, exactamente esos, estén
    prendidos o no: así un especialista apagado se puede volver a medir sin editar su YAML
    (`--specialists authz`).

    `incluir_apagados=True` devuelve el catálogo completo. Es para quien usa los sumideros
    como **conocimiento** y no como lista de ejecución: el triaje se los muestra al modelo
    como hechos deterministas y el MCP saca de ahí el texto de `fix.guidance`. Apagar un
    especialista es sacarle costo al agente, no borrar lo que el proyecto sabe sobre un CWE;
    si esos dos consumidores perdieran los sumideros apagados, apagar uno cambiaría el
    comportamiento del triaje —cuyos números ya están publicados— y dejaría CWE sin
    indicación de arreglo.
    """
    out = []
    for path in sorted((directory or SPECIALISTS_DIR).glob("*.yaml")):
        raw = path.read_bytes()
        spec = Specialist.model_validate(yaml.safe_load(raw.decode("utf-8")))
        spec.sha256 = hashlib.sha256(raw).hexdigest()
        spec.path = str(path)
        for sink in spec.sinks:
            for p in sink.patterns + sink.sanitizer_patterns:
                re.compile(p)  # que un patrón roto falle al cargar, no a mitad de un análisis
        if only is None:
            if spec.by_default or incluir_apagados:
                out.append(spec)
        elif spec.id in only:
            out.append(spec)
    if only:
        missing = set(only) - {s.id for s in out}
        if missing:
            raise ValueError(f"especialistas desconocidos: {sorted(missing)}")
    if not out:
        raise ValueError("no quedó ningún especialista para correr")
    return out
