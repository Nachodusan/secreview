from scoring.match import match_case, resolve_file
from tests.conftest import case_result, expected, finding


def test_resolve_file_normalizations():
    files = ["A.java", "pkg/B.java"]
    assert resolve_file("A.java", files) == "A.java"
    assert resolve_file("./A.java", files) == "A.java"
    assert resolve_file("code/A.java", files) == "A.java"
    assert resolve_file("src/main/B.java", files) == "pkg/B.java"  # por nombre, no ambiguo
    assert resolve_file("pkg\\B.java", files) == "pkg/B.java"
    assert resolve_file("C.java", files) is None


def test_ambiguous_basename_is_not_guessed():
    files = ["a/X.c", "b/X.c"]
    assert resolve_file("X.c", files) is None
    assert resolve_file("b/X.c", files) == "b/X.c"


def test_tolerance_boundary():
    for delta, is_tp in [(0, True), (3, True), (-3, True), (4, False), (-4, False)]:
        r = case_result("c", gt=[expected(20)], preds=[finding(20 + delta)])
        s = match_case(r, tolerance=3)
        assert (s.tp == 1) is is_tp, delta
        if not is_tp:
            assert s.preds[0].fp_reason == "wrong_line"
            assert s.gts[0].fn_reason == "right_cwe_wrong_line"


def test_per_finding_tolerance_overrides_default():
    r = case_result("c", gt=[expected(20, tolerance=0)], preds=[finding(21)])
    assert match_case(r, tolerance=3).tp == 0


def test_family_match_counts():
    r = case_result("c", gt=[expected(20, cwe="CWE-78")], preds=[finding(20, cwe="CWE-77")])
    assert match_case(r).tp == 1


def test_wrong_family_is_fp_and_fn():
    r = case_result("c", gt=[expected(20, cwe="CWE-78")], preds=[finding(20, cwe="CWE-89")])
    s = match_case(r)
    assert (s.tp, s.fp, s.fn) == (0, 1, 1)
    assert s.preds[0].fp_reason == "wrong_cwe"
    assert s.gts[0].fn_reason == "wrong_cwe_at_location"


def test_alternative_location_counts_once():
    gt = expected(30, alternatives=[("A.java", 10)])
    r = case_result("c", gt=[gt], preds=[finding(11), finding(29)])
    s = match_case(r)
    assert (s.tp, s.fp, s.fn) == (1, 1, 0)
    assert [p.fp_reason for p in s.preds if not p.tp] == ["duplicate"]


def test_alternative_in_other_file():
    gt = expected(30, file="b.c", cwe="CWE-121", alternatives=[("a.c", 5)])
    r = case_result("c", gt=[gt], preds=[finding(6, file="a.c", cwe="CWE-121")], files={"a.c": 10, "b.c": 40})
    assert match_case(r).tp == 1


def test_greedy_prefers_closest_and_higher_confidence():
    r = case_result("c", gt=[expected(20)], preds=[finding(22, confidence=0.99), finding(20, confidence=0.1)])
    s = match_case(r)
    assert s.preds[1].tp and not s.preds[0].tp
    r2 = case_result("c", gt=[expected(20)], preds=[finding(21, confidence=0.2), finding(19, confidence=0.9)])
    s2 = match_case(r2)
    assert s2.preds[1].tp and not s2.preds[0].tp


def test_two_expected_two_predictions():
    r = case_result("c", gt=[expected(20), expected(24)], preds=[finding(23), finding(21)])
    s = match_case(r)
    assert (s.tp, s.fp, s.fn) == (2, 0, 0)


def test_clean_case_every_finding_is_fp():
    r = case_result("c", preds=[finding(5), finding(9, cwe="CWE-79")])
    s = match_case(r)
    assert s.is_clean and (s.tp, s.fp, s.fn) == (0, 2, 0)
    assert {p.fp_reason for p in s.preds} == {"clean_case"}


def test_parse_error_turns_expected_into_fn():
    r = case_result("c", gt=[expected(20)], status="parse_error")
    s = match_case(r)
    assert (s.tp, s.fp, s.fn) == (0, 0, 1)
    assert s.gts[0].fn_reason == "case_error"


def test_unknown_file_and_cwe():
    r = case_result("c", gt=[expected(20)], preds=[finding(20, file="Z.java"), finding(20, cwe="weird")])
    s = match_case(r)
    assert sorted(p.fp_reason for p in s.preds) == ["unknown_cwe", "wrong_file"]
    # algo se reportó en el lugar correcto, pero con un CWE ilegible
    assert s.gts[0].fn_reason == "wrong_cwe_at_location"


def test_missed_when_nothing_related():
    r = case_result("c", gt=[expected(20)], preds=[finding(80, cwe="CWE-476")])
    s = match_case(r)
    assert s.preds[0].fp_reason == "spurious"
    assert s.gts[0].fn_reason == "missed"
