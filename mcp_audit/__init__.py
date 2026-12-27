"""Auditoría de lo que un agente LEE de un servidor MCP (pilar 2).

Determinístico y local: sin modelo, sin red. Ver `results/pilar2/criterio_pinning.md`.
"""
from mcp_audit.pinning import (CLASES, Evento, comparar, digest_de_definicion,
                               invisibles, texto_canonico)

__all__ = ["CLASES", "Evento", "comparar", "digest_de_definicion", "invisibles",
           "texto_canonico"]
