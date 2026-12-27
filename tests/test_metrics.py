"""Métricas sobre un corpus sintético fijo, con los valores esperados calculados a mano."""

import pytest

from scoring.metrics import compute_metrics
from scoring.stats import f1, mcnemar_exact, percentile, wilson_interval
from tests.conftest import case_result, expected, finding


@pytest.fixture
def synthetic():
    return [
        # c1 vulnerable CWE-89: TP exacto
        case_result("c1", gt=[expected(20)], preds=[finding(21)], pair="p1", role="vulnerable"),
        # c2 vulnerable CWE-78: línea fuera de tolerancia -> FP + FN
        case_result("c2", gt=[expected(50, cwe="CWE-78")], preds=[finding(40, cwe="CWE-78")], pair="p2", role="vulnerable"),
        # c3 vulnerable CWE-89 con alternativa: TP por la alternativa, un duplicado y un CWE equivocado
        case_result("c3", gt=[expected(30, alternatives=[("A.java", 10)])],
                    preds=[finding(11), finding(29), finding(30, cwe="CWE-79")]),
        # c4 vulnerable CWE-121 con parse_error -> FN
        case_result("c4", gt=[expected(15, cwe="CWE-121", file="A.c")], status="parse_error",
                    files={"A.c": 40}, pair="p3", role="vulnerable"),
        # c5 limpio (par de CWE-89) con un FP
        case_result("c5", preds=[finding(20)], pair="p1", role="parcheado", pair_cwe=["CWE-89"]),
        # c6 limpio (par de CWE-78) sin findings
        case_result("c6", pair="p2", role="parcheado", pair_cwe=["CWE-78"]),
        # c7 limpio (par de CWE-121) con parse_error -> fuera del FPR
        case_result("c7", status="parse_error", pair="p3", role="parcheado", pair_cwe=["CWE-121"]),
        # c8 vulnerable CWE-416 sin findings -> FN
        case_result("c8", gt=[expected(5, cwe="CWE-416", file="A.c")], files={"A.c": 40}),
    ]


def test_global_counts(synthetic):
    m = compute_metrics(synthetic)
    assert (m.tp, m.fp, m.fn) == (2, 4, 3)
    assert m.precision.value == pytest.approx(2 / 6)
    assert m.recall.value == pytest.approx(2 / 5)
    assert m.f1 == pytest.approx(2 * (2 / 6) * (2 / 5) / ((2 / 6) + (2 / 5)))
    assert (m.n_cases, m.n_vulnerable, m.n_clean) == (8, 5, 3)


def test_reasons(synthetic):
    m = compute_metrics(synthetic)
    assert m.fp_reasons == {"wrong_line": 1, "duplicate": 1, "wrong_cwe": 1, "clean_case": 1}
    assert m.fn_reasons == {"right_cwe_wrong_line": 1, "case_error": 1, "missed": 1}


def test_per_cwe_rows_partition_the_totals(synthetic):
    m = compute_metrics(synthetic)
    rows = {r.key: r for r in m.by_cwe}
    assert (rows["CWE-89"].tp, rows["CWE-89"].fn, rows["CWE-89"].fp, rows["CWE-89"].fp_on_clean) == (2, 0, 2, 1)
    assert (rows["CWE-78"].tp, rows["CWE-78"].fn, rows["CWE-78"].fp) == (0, 1, 1)
    assert (rows["CWE-79"].tp, rows["CWE-79"].fn, rows["CWE-79"].fp) == (0, 0, 1)
    assert (rows["CWE-121"].fn, rows["CWE-416"].fn) == (1, 1)
    assert rows["CWE-89"].precision == pytest.approx(0.5)
    assert rows["CWE-89"].recall == pytest.approx(1.0)
    assert rows["CWE-78"].f1 == 0.0
    for total, attr in ((m.tp, "tp"), (m.fp, "fp"), (m.fn, "fn")):
        assert sum(getattr(r, attr) for r in m.by_cwe) == total
        assert sum(getattr(r, attr) for r in m.by_family) == total


def test_family_rows(synthetic):
    m = compute_metrics(synthetic)
    fams = {r.key: r for r in m.by_family}
    # CWE-79 (FP en c3) y CWE-89 son familias distintas
    assert fams["sql_injection"].fp == 2 and fams["xss"].fp == 1
    assert fams["memory_bounds"].fn == 1 and fams["memory_lifecycle"].fn == 1


def test_clean_case_fpr_excludes_errors(synthetic):
    m = compute_metrics(synthetic)
    assert (m.clean.n_clean, m.clean.n_evaluated, m.clean.n_errors, m.clean.n_flagged) == (3, 2, 1, 1)
    assert m.clean.fpr.value == pytest.approx(0.5)
    assert m.clean.fp_findings == 1
    assert m.clean.by_pair_cwe["CWE-89"].k == 1 and m.clean.by_pair_cwe["CWE-78"].k == 0
    assert "CWE-121" not in m.clean.by_pair_cwe


def test_case_level_and_file_level(synthetic):
    m = compute_metrics(synthetic)
    assert (m.vulnerable_detected.k, m.vulnerable_detected.n) == (2, 5)
    assert (m.vulnerable_flagged.k, m.vulnerable_flagged.n) == (3, 5)
    assert (m.file_level_recall.k, m.file_level_recall.n) == (3, 5)  # c2 cuenta: CWE bien, línea mal


def test_pairs(synthetic):
    p = compute_metrics(synthetic).pairs
    assert (p.n_pairs, p.n_with_errors) == (3, 1)
    assert (p.pair_correct, p.pair_correct_strict, p.both_flagged, p.both_clean, p.reversed) == (1, 0, 1, 0, 0)


def test_parse_stats(synthetic):
    ps = compute_metrics(synthetic).parse
    assert ps.status == {"ok": 6, "parse_error": 2}
    assert (ps.parse_error.k, ps.parse_error.n) == (2, 8)


def test_tolerance_changes_results(synthetic):
    wide = compute_metrics(synthetic, tolerance=10)
    assert wide.tp == 3  # c2 (40 vs 50) entra con ±10


def test_empty_run():
    m = compute_metrics([])
    assert (m.tp, m.fp, m.fn, m.f1) == (0, 0, 0, 0.0)
    assert m.precision.value == 0.0


def test_wilson_known_values():
    lo, hi = wilson_interval(0, 10)
    assert lo == 0.0 and hi == pytest.approx(0.2775, abs=1e-3)
    lo, hi = wilson_interval(5, 10)
    assert lo == pytest.approx(0.2366, abs=1e-3) and hi == pytest.approx(0.7634, abs=1e-3)
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_mcnemar_exact():
    assert mcnemar_exact(0, 0) == 1.0
    assert mcnemar_exact(5, 0) == pytest.approx(0.0625)
    assert mcnemar_exact(6, 0) == pytest.approx(0.03125)
    assert mcnemar_exact(3, 3) == 1.0


def test_small_helpers():
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([], 95) == 0.0
    assert f1(0, 0) == 0.0
