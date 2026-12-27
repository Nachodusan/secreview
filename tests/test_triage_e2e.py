"""Triaje con el modelo local real sobre el dataset fijo de findings mezclados: tiene que
conservar los tres reales y descartar los cuatro falsos positivos conocidos.

    SECREVIEW_E2E=1 .venv/bin/python -m pytest tests/test_triage_e2e.py -s
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from tests.test_agent_e2e import MODEL, _ollama_has
from tests.test_triage import HEAD, load_dataset
from triage.pipeline import TriageConfig, run_triage
from triage.report import write_outputs

pytestmark = pytest.mark.skipif(
    not os.environ.get("SECREVIEW_E2E") or not _ollama_has(MODEL),
    reason="E2E con modelo real: definí SECREVIEW_E2E=1 y tené Ollama con el modelo",
)


def test_real_model_keeps_true_and_discards_false_positives(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(HEAD, repo)
    origins, labels = load_dataset()
    run = run_triage(repo, origins, TriageConfig(model=MODEL))
    out = Path(os.environ.get("SECREVIEW_E2E_OUT", tmp_path / "out"))
    write_outputs(run, out, title="Triaje del dataset fijo")
    for loc, label in labels.items():
        f = next(x for x in run.findings if any((o.file, o.line) == loc for o in x.origins))
        why = f.triage.justification if f.triage else f.motive
        if label == "tp":
            assert f.status in ("mostrado", "incierto"), f"descartó un real en {loc}: {why}"
        else:
            assert f.status == "descartado", f"no descartó el falso positivo en {loc} ({f.status}): {why}"
    assert run.metrics.explotable >= 2  # los reales no pueden terminar todos como inciertos
