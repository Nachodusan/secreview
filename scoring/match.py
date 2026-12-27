"""Matching de findings predichos contra el ground truth de un caso.

Un finding es verdadero positivo si:
  1. el archivo coincide (normalizando rutas: './', 'code/', o solo el nombre si no es ambiguo),
  2. la línea cae a ±tolerancia de alguna ubicación del finding esperado,
  3. el CWE es el esperado o de la misma familia (scoring/cwe_families.yaml).

Cada finding esperado se puede emparejar una sola vez; cada predicción también. El
emparejamiento es greedy por distancia de línea (y a igualdad, mayor confianza).
Las predicciones sobrantes son FP, incluidos los duplicados de una falla ya encontrada:
para el desarrollador que lee el reporte, un duplicado también es ruido. El motivo de
cada FP y de cada FN queda registrado para el diagnóstico.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Literal

from runner.corpus import DEFAULT_LINE_TOLERANCE, ExpectedFinding
from runner.records import CaseResult
from runner.schema import Finding
from scoring.cwe import parse_cwe, same_family

FpReason = Literal["clean_case", "unknown_cwe", "wrong_file", "wrong_cwe", "wrong_line", "duplicate", "spurious"]
FnReason = Literal["case_error", "wrong_cwe_at_location", "right_cwe_wrong_line", "missed"]


@dataclass
class PredMatch:
    index: int
    finding: Finding
    cwe: str | None
    cwe_method: str
    file: str | None
    tp: bool = False
    gt_index: int | None = None
    line_distance: int | None = None
    fp_reason: FpReason | None = None


@dataclass
class GtMatch:
    index: int
    expected: ExpectedFinding
    matched_by: int | None = None
    fn_reason: FnReason | None = None
    found_in_file: bool = False  # alguna predicción de la misma familia en el mismo archivo


@dataclass
class CaseScore:
    case_id: str
    is_clean: bool
    status: str
    preds: list[PredMatch] = field(default_factory=list)
    gts: list[GtMatch] = field(default_factory=list)

    @property
    def tp(self) -> int:
        return sum(1 for p in self.preds if p.tp)

    @property
    def fp(self) -> int:
        return sum(1 for p in self.preds if not p.tp)

    @property
    def fn(self) -> int:
        return sum(1 for g in self.gts if g.matched_by is None)

    @property
    def errored(self) -> bool:
        return self.status in ("parse_error", "call_error")


def resolve_file(predicted: str, files: list[str]) -> str | None:
    """Mapea el `file` que emitió el modelo a un archivo real del caso."""
    p = predicted.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    if p.startswith("code/"):
        p = p[5:]
    if p in files:
        return p
    base = posixpath.basename(p)
    by_base = [f for f in files if posixpath.basename(f) == base]
    if len(by_base) == 1:
        return by_base[0]
    suffix = [f for f in files if f.endswith("/" + p)]
    if len(suffix) == 1:
        return suffix[0]
    return None


def _loc_distance(pred: PredMatch, gt: ExpectedFinding) -> int | None:
    best = None
    for loc in gt.locations():
        if loc.file == pred.file:
            d = abs(pred.finding.line - loc.line)
            best = d if best is None else min(best, d)
    return best


def match_case(result: CaseResult, *, tolerance: int = DEFAULT_LINE_TOLERANCE) -> CaseScore:
    score = CaseScore(case_id=result.case_id, is_clean=result.is_clean, status=result.status)
    score.gts = [GtMatch(i, g) for i, g in enumerate(result.ground_truth)]
    if result.status in ("parse_error", "call_error"):
        for g in score.gts:
            g.fn_reason = "case_error"
        return score

    files = list(result.files)
    for i, f in enumerate(result.findings):
        parsed = parse_cwe(f.cwe)
        score.preds.append(PredMatch(i, f, parsed.cwe, parsed.method, resolve_file(f.file, files)))

    # candidatos (distancia, -confianza, pred, gt)
    candidates: list[tuple[int, float, int, int]] = []
    for p in score.preds:
        if p.file is None or p.cwe is None:
            continue
        for g in score.gts:
            tol = g.expected.tolerance if g.expected.tolerance is not None else tolerance
            d = _loc_distance(p, g.expected)
            if d is not None and d <= tol and same_family(p.cwe, g.expected.cwe):
                candidates.append((d, -p.finding.confidence, p.index, g.index))
    for d, _, pi, gi in sorted(candidates):
        p, g = score.preds[pi], score.gts[gi]
        if p.tp or g.matched_by is not None:
            continue
        p.tp, p.gt_index, p.line_distance = True, gi, d
        g.matched_by = pi

    for p in score.preds:
        if p.tp:
            continue
        if score.is_clean:
            p.fp_reason = "clean_case"
        elif p.cwe is None:
            p.fp_reason = "unknown_cwe"
        elif p.file is None:
            p.fp_reason = "wrong_file"
        else:
            reason: FpReason = "spurious"
            for g in score.gts:
                tol = g.expected.tolerance if g.expected.tolerance is not None else tolerance
                d = _loc_distance(p, g.expected)
                fam = same_family(p.cwe, g.expected.cwe)
                if d is not None and d <= tol and fam:
                    reason = "duplicate"
                    break
                if d is not None and d <= tol and not fam:
                    reason = "wrong_cwe"
                elif d is not None and fam and reason == "spurious":
                    reason = "wrong_line"
            p.fp_reason = reason

    for g in score.gts:
        same_file_family = [
            p for p in score.preds
            if p.cwe is not None and same_family(p.cwe, g.expected.cwe)
            and p.file in {loc.file for loc in g.expected.locations()}
        ]
        g.found_in_file = bool(same_file_family)
        if g.matched_by is not None:
            continue
        tol = g.expected.tolerance if g.expected.tolerance is not None else tolerance
        distances = [_loc_distance(p, g.expected) for p in score.preds if p.file is not None]
        if any(d is not None and d <= tol for d in distances):
            g.fn_reason = "wrong_cwe_at_location"
        elif same_file_family:
            g.fn_reason = "right_cwe_wrong_line"
        else:
            g.fn_reason = "missed"
    return score
