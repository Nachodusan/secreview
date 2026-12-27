"""Contrato de salida del modelo: el esquema de findings que comparten las cuatro fases."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high"]


class Finding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    file: str
    line: int = Field(ge=0)
    cwe: str
    severity: Severity
    reasoning: str
    confidence: float = Field(ge=0.0, le=1.0)


class FindingsResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    findings: list[Finding]


# Esquema JSON que se le pasa a Ollama en modo `--json-mode schema` (decodificación restringida).
FINDINGS_JSON_SCHEMA: dict = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "file": {"type": "string"},
                    "line": {"type": "integer"},
                    "cwe": {"type": "string"},
                    "severity": {"type": "string", "enum": ["low", "medium", "high"]},
                    "reasoning": {"type": "string"},
                    "confidence": {"type": "number"},
                },
                "required": ["file", "line", "cwe", "severity", "reasoning", "confidence"],
            },
        }
    },
    "required": ["findings"],
}

# Ejemplo que se inserta en los prompts como {{schema}}.
SCHEMA_EXAMPLE = json.dumps(
    {
        "findings": [
            {
                "file": "str",
                "line": 0,
                "cwe": "CWE-<number>",
                "severity": "low|medium|high",
                "reasoning": "str",
                "confidence": 0.0,
            }
        ]
    }
)
