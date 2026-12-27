"""Punta a punta con el modelo local real: el agente tiene que encontrar las tres
vulnerabilidades sembradas en el PR de ejemplo y no marcar ninguno de los tres casos
limpios equivalentes.

Necesita Ollama con el modelo, y tarda unos minutos, así que corre solo con
SECREVIEW_E2E=1:

    SECREVIEW_E2E=1 .venv/bin/python -m pytest tests/test_agent_e2e.py -s
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest

from agent.run import ReviewConfig, review, write_outputs
from scoring.cwe import same_family
from tests.pr_fixture import expected, make_pr_repo, pr_diff

MODEL = os.environ.get("SECREVIEW_E2E_MODEL", "qwen2.5-coder:7b")


def _ollama_has(model: str) -> bool:
    try:
        tags = httpx.get("http://localhost:11434/api/tags", timeout=3).json().get("models", [])
    except httpx.HTTPError:
        return False
    return any(m.get("name") == model for m in tags)


pytestmark = pytest.mark.skipif(
    not os.environ.get("SECREVIEW_E2E") or not _ollama_has(MODEL),
    reason="E2E con modelo real: definí SECREVIEW_E2E=1 y tené Ollama con el modelo",
)


def test_agent_finds_seeded_vulns_and_spares_clean_twins(tmp_path):
    repo = make_pr_repo(tmp_path / "repo")
    result = review(repo, pr_diff(repo), ReviewConfig(model=MODEL))
    out = write_outputs(result, Path(os.environ.get("SECREVIEW_E2E_OUT", tmp_path / "out")))
    gt = expected()

    for v in gt["vulnerable"]:
        hits = [f for f in result.findings if f.file == v["archivo"] and abs(f.line - v["linea"]) <= 3
                and same_family(f.cwe, v["cwe"])]
        assert hits, f"no encontró {v['cwe']} en {v['archivo']}:{v['linea']} ({v['nota']}); traza: {out['trace']}"
        assert hits[0].confidence >= 0.5
        assert f"{v['archivo']}:" in hits[0].reasoning  # la cadena cita archivo:línea

    for c in gt["limpio"]:
        flagged = [f for f in result.findings if f.file == c["archivo"] and c["desde"] <= f.line <= c["hasta"]]
        assert not flagged, f"marcó el caso limpio {c['funcion']} ({c['nota']}): {flagged}"

    assert not result.stats["cost_limit_reached"]
    assert result.trace.of_type("tool_call") and result.trace.of_type("llm_call")
