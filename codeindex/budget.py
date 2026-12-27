"""Presupuesto de salida: el agente tiene contexto chico, así que las listas y el código
se cortan a N tokens aproximados y la respuesta dice que se cortó."""

from __future__ import annotations

import math
from typing import TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)

CHARS_PER_TOKEN = 3.5  # aproximación conservadora para código


def approx_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN)


def fit_list(items: list[T], max_tokens: int | None) -> tuple[list[T], bool]:
    """Toma elementos en orden hasta agotar el presupuesto. Devuelve (lista, truncada)."""
    if max_tokens is None:
        return items, False
    out: list[T] = []
    used = 0
    for item in items:
        cost = approx_tokens(item.model_dump_json())
        if out and used + cost > max_tokens:
            return out, True
        out.append(item)
        used += cost
    return out, False


def fit_lines(lines: list[str], max_tokens: int | None) -> tuple[list[str], bool]:
    if max_tokens is None:
        return lines, False
    out: list[str] = []
    used = 0
    for line in lines:
        cost = approx_tokens(line + "\n")
        if out and used + cost > max_tokens:
            return out, True
        out.append(line)
        used += cost
    return out, False
