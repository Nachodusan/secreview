"""Plantillas de prompt versionadas (prompts/<id>.yaml).

Cada plantilla tiene `system`, `user` y `retry` (el mensaje de corrección cuando el JSON
es inválido). Los marcadores son {{language}}, {{files}}, {{schema}} y, en `retry`,
{{error}}. Se usa reemplazo literal, no str.format, porque el código trae llaves.

El hash del prompt es el sha256 del archivo de la plantilla: cualquier cambio, aunque
sea un espacio, produce otra versión, otra entrada de caché y otra fila en el compare.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import yaml

from runner.corpus import Case
from runner.schema import SCHEMA_EXAMPLE

PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"

_LANG_FENCE = {"c": "c", "cpp": "cpp", "java": "java", "python": "python", "javascript": "javascript",
               "typescript": "typescript"}


@dataclass(frozen=True)
class PromptTemplate:
    id: str
    path: Path
    sha256: str
    system: str
    user: str
    retry: str
    description: str


def load_prompt(ref: str) -> PromptTemplate:
    """`ref` puede ser un id ("v1") o una ruta a un .yaml."""
    path = Path(ref)
    if not path.suffix:
        path = PROMPTS_DIR / f"{ref}.yaml"
    if not path.exists():
        available = ", ".join(sorted(p.stem for p in PROMPTS_DIR.glob("*.yaml")))
        raise FileNotFoundError(f"No existe el prompt {ref!r}. Disponibles: {available}")
    raw = path.read_bytes()
    data = yaml.safe_load(raw.decode("utf-8"))
    for key in ("system", "user", "retry"):
        if not isinstance(data.get(key), str):
            raise ValueError(f"{path}: falta la clave {key!r}")
    return PromptTemplate(
        id=str(data.get("id") or path.stem),
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        system=data["system"],
        user=data["user"],
        retry=data["retry"],
        description=str(data.get("descripcion", "")),
    )


def number_lines(text: str) -> str:
    lines = text.rstrip("\n").split("\n")
    width = max(3, len(str(len(lines))))
    return "\n".join(f"{i:>{width}} | {line}" for i, line in enumerate(lines, start=1))


def render_files(case: Case) -> str:
    fence = _LANG_FENCE.get(case.meta.language, "")
    parts = []
    for name in sorted(case.files):
        parts.append(f"### File: {name}\n```{fence}\n{number_lines(case.files[name])}\n```")
    return "\n\n".join(parts)


def _fill(template: str, values: dict[str, str]) -> str:
    out = template
    for key, value in values.items():
        out = out.replace("{{" + key + "}}", value)
    return out


def render_messages(prompt: PromptTemplate, case: Case) -> list[dict[str, str]]:
    values = {"language": case.meta.language, "files": render_files(case), "schema": SCHEMA_EXAMPLE}
    return [
        {"role": "system", "content": _fill(prompt.system, values).strip()},
        {"role": "user", "content": _fill(prompt.user, values).strip()},
    ]


def render_retry(prompt: PromptTemplate, error: str) -> str:
    return _fill(prompt.retry, {"error": error, "schema": SCHEMA_EXAMPLE}).strip()


def messages_hash(messages: list[dict[str, str]]) -> str:
    h = hashlib.sha256()
    for m in messages:
        h.update(m["role"].encode() + b"\x00" + m["content"].encode() + b"\x01")
    return h.hexdigest()
