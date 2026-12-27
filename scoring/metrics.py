"""Métricas de una corrida.

Reglas de conteo (documentadas en el README; los tests las fijan):
  - Precision = TP / (TP + FP); recall = TP / findings esperados; F1 armónica.
  - Un caso con parse_error o call_error NO se descarta: sus findings esperados cuentan
    como FN. Descartarlo inflaría el recall.
  - La tasa de falsos positivos sobre casos limpios = casos limpios con ≥1 finding /
    casos limpios evaluados. Los limpios con error se excluyen del denominador (no hay
    predicción que juzgar) y se reportan aparte; contarlos como aciertos inflaría la
    especificidad.
  - Desglose por CWE: el TP y el FN van a la fila del CWE esperado; el FP va a la fila
    del CWE que predijo el modelo. Así las filas particionan exactamente los totales
    globales (la suma de las filas da el global) y la precision de una fila responde
    "cuando el modelo dice X, ¿acierta?".
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable

from pydantic import BaseModel, Field, computed_field

from runner.corpus import DEFAULT_LINE_TOLERANCE
from runner.records import CaseResult, RunRecord
from scoring.cwe import family_label
from scoring.match import CaseScore, match_case
from scoring.stats import f1, percentile, safe_div, wilson_interval


class Rate(BaseModel):
    k: int
    n: int
    value: float
    ci_low: float
    ci_high: float

    @classmethod
    def of(cls, k: int, n: int) -> Rate:
        lo, hi = wilson_interval(k, n)
        return cls(k=k, n=n, value=safe_div(k, n), ci_low=lo, ci_high=hi)


class Row(BaseModel):
    key: str
    tp: int = 0
    fn: int = 0
    fp: int = 0
    fp_on_clean: int = 0

    @computed_field  # type: ignore[prop-decorator]
    @property
    def expected(self) -> int:
        return self.tp + self.fn

    @computed_field  # type: ignore[prop-decorator]
    @property
    def precision(self) -> float:
        return safe_div(self.tp, self.tp + self.fp)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def recall(self) -> float:
        return safe_div(self.tp, self.tp + self.fn)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def f1(self) -> float:
        return f1(self.precision, self.recall)


class CleanStats(BaseModel):
    n_clean: int
    n_evaluated: int
    n_errors: int
    n_flagged: int
    fpr: Rate
    fp_findings: int
    by_pair_cwe: dict[str, Rate] = Field(default_factory=dict)


class PairStats(BaseModel):
    """Métricas por par (estilo PrimeVul): un par = versión vulnerable + parcheada."""

    n_pairs: int
    n_with_errors: int
    pair_correct: int  # vulnerable marcado, parcheado limpio
    pair_correct_strict: int  # además la vulnerable tiene un TP (lugar y CWE correctos)
    both_flagged: int
    both_clean: int
    reversed: int  # vulnerable limpio, parcheado marcado


class ParseStats(BaseModel):
    status: dict[str, int]
    parse_modes: dict[str, int]
    parse_error: Rate
    call_error: int
    invalid_findings: int
    cases_with_normalizations: int
    cwe_from_alias: int
    cwe_unparsed: int
    output_truncated: int
    context_saturated: int


class Dist(BaseModel):
    mean: float
    p50: float
    p95: float
    max: float
    total: float

    @classmethod
    def of(cls, values: list[float]) -> Dist:
        if not values:
            return cls(mean=0, p50=0, p95=0, max=0, total=0)
        return cls(mean=sum(values) / len(values), p50=percentile(values, 50), p95=percentile(values, 95),
                   max=max(values), total=sum(values))


class Metrics(BaseModel):
    tolerance: int
    n_cases: int
    n_vulnerable: int
    n_clean: int
    tp: int
    fp: int
    fn: int
    precision: Rate
    recall: Rate
    f1: float
    fp_reasons: dict[str, int]
    fn_reasons: dict[str, int]
    file_level_recall: Rate
    vulnerable_detected: Rate  # casos vulnerables con ≥1 TP
    vulnerable_flagged: Rate  # casos vulnerables con ≥1 finding de cualquier tipo
    by_cwe: list[Row]
    by_family: list[Row]
    clean: CleanStats
    pairs: PairStats
    parse: ParseStats
    latency_ms: Dist  # tiempo de servidor (total_duration de Ollama), sumando reintentos
    wall_ms: Dist  # tiempo visto por el cliente, incluye cola por concurrencia
    model_loads: int
    prompt_tokens: Dist
    completion_tokens: Dist


def score_cases(cases: Iterable[CaseResult], tolerance: int = DEFAULT_LINE_TOLERANCE) -> list[CaseScore]:
    return [match_case(c, tolerance=tolerance) for c in cases]


def _rows(scores: list[CaseScore], keyfn) -> list[Row]:
    rows: dict[str, Row] = {}

    def row(key: str) -> Row:
        if key not in rows:
            rows[key] = Row(key=key)
        return rows[key]

    for s in scores:
        for g in s.gts:
            r = row(keyfn(g.expected.cwe))
            if g.matched_by is None:
                r.fn += 1
            else:
                r.tp += 1
        for p in s.preds:
            if p.tp:
                continue
            r = row(keyfn(p.cwe) if p.cwe else "sin CWE")
            r.fp += 1
            if s.is_clean:
                r.fp_on_clean += 1
    return sorted(rows.values(), key=lambda r: (-r.expected, -r.fp, r.key))


def compute_metrics(results: list[CaseResult], tolerance: int = DEFAULT_LINE_TOLERANCE) -> Metrics:
    scores = score_cases(results, tolerance)
    by_id = {r.case_id: r for r in results}
    tp = sum(s.tp for s in scores)
    fp = sum(s.fp for s in scores)
    fn = sum(s.fn for s in scores)
    n_expected = tp + fn
    precision = Rate.of(tp, tp + fp)
    recall = Rate.of(tp, n_expected)

    fp_reasons = Counter(p.fp_reason for s in scores for p in s.preds if not p.tp)
    fn_reasons = Counter(g.fn_reason for s in scores for g in s.gts if g.matched_by is None)
    file_found = sum(1 for s in scores for g in s.gts if g.found_in_file or g.matched_by is not None)

    vuln = [s for s in scores if not s.is_clean]
    clean = [s for s in scores if s.is_clean]
    clean_eval = [s for s in clean if not s.errored]
    flagged = [s for s in clean_eval if s.preds]

    by_pair_cwe: dict[str, list[bool]] = defaultdict(list)
    for s in clean_eval:
        for cwe in by_id[s.case_id].meta.get("cwe_del_par") or ["sin par"]:
            by_pair_cwe[cwe].append(bool(s.preds))

    # pares
    pairs: dict[str, dict[str, CaseScore]] = defaultdict(dict)
    for s in scores:
        r = by_id[s.case_id]
        if r.pair_id and r.role:
            pairs[r.pair_id][r.role] = s
    complete = {k: v for k, v in pairs.items() if "vulnerable" in v and "parcheado" in v}
    ok_pairs = {k: v for k, v in complete.items() if not v["vulnerable"].errored and not v["parcheado"].errored}
    pc = pcs = pv = pb = pr = 0
    for v in ok_pairs.values():
        vf, ff = bool(v["vulnerable"].preds), bool(v["parcheado"].preds)
        vt = v["vulnerable"].tp > 0
        pc += vf and not ff
        pcs += vt and not ff
        pv += vf and ff
        pb += not vf and not ff
        pr += not vf and ff

    status = Counter(r.status for r in results)
    modes = Counter((r.parse_mode or "none") for r in results if r.status in ("ok", "ok_retry"))
    n_model_cases = sum(1 for r in results if r.status != "call_error")
    alias = sum(1 for s in scores for p in s.preds if p.cwe_method == "alias")
    unparsed = sum(1 for s in scores for p in s.preds if p.cwe_method == "unparsed")

    timed = [r for r in results if r.status != "call_error" and r.attempts]
    return Metrics(
        tolerance=tolerance,
        n_cases=len(results),
        n_vulnerable=len(vuln),
        n_clean=len(clean),
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1(precision.value, recall.value),
        fp_reasons=dict(fp_reasons),
        fn_reasons=dict(fn_reasons),
        file_level_recall=Rate.of(file_found, n_expected),
        vulnerable_detected=Rate.of(sum(1 for s in vuln if s.tp > 0), len(vuln)),
        vulnerable_flagged=Rate.of(sum(1 for s in vuln if s.preds), len(vuln)),
        by_cwe=_rows(scores, lambda c: c),
        by_family=_rows(scores, family_label),
        clean=CleanStats(
            n_clean=len(clean),
            n_evaluated=len(clean_eval),
            n_errors=len(clean) - len(clean_eval),
            n_flagged=len(flagged),
            fpr=Rate.of(len(flagged), len(clean_eval)),
            fp_findings=sum(s.fp for s in clean_eval),
            by_pair_cwe={k: Rate.of(sum(v), len(v)) for k, v in sorted(by_pair_cwe.items())},
        ),
        pairs=PairStats(n_pairs=len(complete), n_with_errors=len(complete) - len(ok_pairs), pair_correct=pc,
                        pair_correct_strict=pcs, both_flagged=pv, both_clean=pb, reversed=pr),
        parse=ParseStats(
            status=dict(status),
            parse_modes=dict(modes),
            parse_error=Rate.of(status.get("parse_error", 0), n_model_cases),
            call_error=status.get("call_error", 0),
            invalid_findings=sum(len(r.invalid_findings) for r in results),
            cases_with_normalizations=sum(1 for r in results if r.normalizations),
            cwe_from_alias=alias,
            cwe_unparsed=unparsed,
            output_truncated=sum(1 for r in results if r.output_truncated),
            context_saturated=sum(1 for r in results if r.context_saturated),
        ),
        latency_ms=Dist.of([sum(a.total_duration_ms for a in r.attempts) for r in timed]),
        wall_ms=Dist.of([sum(a.wall_ms for a in r.attempts) for r in timed]),
        model_loads=sum(1 for r in timed for a in r.attempts if a.load_duration_ms > 1000),
        prompt_tokens=Dist.of([float(sum(a.prompt_tokens for a in r.attempts)) for r in timed]),
        completion_tokens=Dist.of([float(sum(a.completion_tokens for a in r.attempts)) for r in timed]),
    )


def run_metrics(run: RunRecord) -> Metrics:
    return compute_metrics(run.cases, tolerance=run.config.line_tolerance)
