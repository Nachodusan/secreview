"""Fábricas para armar resultados sintéticos fijos sin pasar por el modelo."""

from __future__ import annotations

from typing import Any

import pytest

from runner.corpus import ExpectedFinding, Location
from runner.records import CaseResult
from runner.schema import Finding


def finding(line: int, cwe: str = "CWE-89", file: str = "A.java", confidence: float = 0.9) -> Finding:
    return Finding(file=file, line=line, cwe=cwe, severity="high", reasoning="r", confidence=confidence)


def expected(line: int, cwe: str = "CWE-89", file: str = "A.java", alternatives: list[tuple[str, int]] | None = None,
             tolerance: int | None = None) -> ExpectedFinding:
    return ExpectedFinding(file=file, line=line, cwe=cwe, tolerance=tolerance,
                           alternatives=[Location(file=f, line=ln) for f, ln in (alternatives or [])])


def case_result(case_id: str, *, gt: list[ExpectedFinding] | None = None, preds: list[Finding] | None = None,
                status: str = "ok", files: dict[str, int] | None = None, pair: str | None = None,
                role: str | None = None, pair_cwe: list[str] | None = None, **extra: Any) -> CaseResult:
    gt = gt or []
    meta: dict[str, Any] = {"id": case_id, "lenguaje": "java", "cwe": sorted({g.cwe for g in gt}), "fuente": "manual"}
    if pair:
        meta["par"] = pair
    if role:
        meta["rol"] = role
    if pair_cwe:
        meta["cwe_del_par"] = pair_cwe
    return CaseResult(
        status=status, findings=preds or [], case_id=case_id, meta=meta, ground_truth=gt,
        files=files or {"A.java": 100}, case_hash="h-" + case_id, messages_hash="m-" + case_id, **extra,
    )


@pytest.fixture
def make_case():
    return case_result
