"""Parseo de la salida cruda del modelo contra el contrato de findings.

Principio: nada se corrige en silencio. Cada relajación (quitar un fence de markdown,
bajar a minúsculas una severidad, convertir 85 en 0.85) queda anotada en
`normalizations`, y cada finding inválido queda en `invalid_findings` con su error.
El reporte cuenta todo eso como métrica propia.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import ValidationError

from runner.schema import Finding

ParseMode = Literal["strict", "fenced", "extracted"]

_FENCE_RE = re.compile(r"^\s*```[a-zA-Z0-9_-]*\s*\n?(.*?)\n?\s*```\s*$", re.DOTALL)

_SEVERITY_MAP = {
    "critical": "high",
    "crit": "high",
    "severe": "high",
    "moderate": "medium",
    "med": "medium",
    "info": "low",
    "informational": "low",
    "minor": "low",
}


@dataclass
class ParseOutcome:
    ok: bool
    findings: list[Finding] = field(default_factory=list)
    mode: ParseMode | None = None
    error: str | None = None
    invalid_findings: list[dict[str, Any]] = field(default_factory=list)
    normalizations: list[str] = field(default_factory=list)


def _first_json_object(text: str) -> str | None:
    """Primer objeto JSON balanceado dentro de un texto (respeta strings y escapes)."""
    start = text.find("{")
    while start != -1:
        depth = 0
        in_str = False
        escape = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = text[start : i + 1]
                    try:
                        json.loads(candidate)
                        return candidate
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None


def _load_json(raw: str, lenient: bool) -> tuple[bool, Any, str]:
    """(ok, valor, modo) si parseó; (False, None, mensaje de error) si no."""
    text = raw.strip()
    try:
        return True, json.loads(text), "strict"
    except json.JSONDecodeError as exc:
        strict_error = f"JSON inválido: {exc.msg} (línea {exc.lineno}, columna {exc.colno})"
    if not lenient:
        return False, None, strict_error
    m = _FENCE_RE.match(text)
    if m:
        try:
            return True, json.loads(m.group(1)), "fenced"
        except json.JSONDecodeError:
            pass
    candidate = _first_json_object(text)
    if candidate is not None:
        return True, json.loads(candidate), "extracted"
    return False, None, strict_error


def _normalize_item(item: dict[str, Any], default_file: str | None, notes: list[str]) -> dict[str, Any]:
    item = dict(item)
    sev = item.get("severity")
    if isinstance(sev, str):
        low = sev.strip().lower()
        mapped = _SEVERITY_MAP.get(low, low)
        if mapped != sev:
            notes.append(f"severity {sev!r}->{mapped!r}")
        item["severity"] = mapped
    conf = item.get("confidence")
    if isinstance(conf, str):
        try:
            conf_f = float(conf.strip().rstrip("%"))
            notes.append(f"confidence {conf!r}->{conf_f}")
            conf = conf_f
            item["confidence"] = conf
        except ValueError:
            pass
    if isinstance(conf, (int, float)) and not isinstance(conf, bool) and 1.0 < conf <= 100.0:
        notes.append(f"confidence {conf}->{conf / 100.0} (porcentaje)")
        item["confidence"] = conf / 100.0
    line = item.get("line")
    if isinstance(line, str) and line.strip().isdigit():
        notes.append(f"line {line!r}->{int(line)}")
        item["line"] = int(line)
    if isinstance(item.get("cwe"), int):
        notes.append(f"cwe {item['cwe']}->'CWE-{item['cwe']}'")
        item["cwe"] = f"CWE-{item['cwe']}"
    if not item.get("file") and default_file is not None:
        notes.append(f"file ausente->{default_file!r} (caso de un solo archivo)")
        item["file"] = default_file
    return item


def parse_findings(raw: str, *, lenient: bool = True, default_file: str | None = None) -> ParseOutcome:
    """Valida la salida contra el contrato.

    Falla (ok=False) si no hay JSON utilizable, si falta la lista `findings`, o si la
    lista tiene elementos pero ninguno es válido. Los findings inválidos sueltos se
    descartan y quedan registrados; no invalidan la respuesta entera.
    """
    parsed, loaded, mode_or_error = _load_json(raw, lenient)
    if not parsed:
        return ParseOutcome(ok=False, error=mode_or_error)
    mode: ParseMode = mode_or_error  # type: ignore[assignment]
    notes: list[str] = []
    if mode != "strict":
        notes.append(f"json recuperado en modo {mode}")

    if not isinstance(loaded, dict):
        return ParseOutcome(ok=False, mode=mode, error="la raíz debe ser un objeto JSON con la clave 'findings'")
    items = loaded.get("findings")
    if not isinstance(items, list):
        return ParseOutcome(ok=False, mode=mode, error="falta la clave 'findings' o no es una lista")

    findings: list[Finding] = []
    invalid: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            invalid.append({"item": item, "error": "el finding no es un objeto"})
            continue
        normalized = _normalize_item(item, default_file, notes)
        try:
            findings.append(Finding.model_validate(normalized))
        except ValidationError as exc:
            errors = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            invalid.append({"item": item, "error": errors})

    if items and not findings:
        return ParseOutcome(
            ok=False,
            mode=mode,
            error="ningún finding cumple el esquema: " + invalid[0]["error"],
            invalid_findings=invalid,
            normalizations=notes,
        )
    return ParseOutcome(ok=True, findings=findings, mode=mode, invalid_findings=invalid, normalizations=notes)
