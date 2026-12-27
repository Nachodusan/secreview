"""Fase 5: servidor MCP para que un agente de código revise su propio diff antes de commitear.

El contrato de la tool vive en `contract.py` y es la única fuente de verdad: el esquema JSON
que ve el agente que llama se genera desde ahí.
"""

from __future__ import annotations

TOOL_VERSION = "0.1.0"
