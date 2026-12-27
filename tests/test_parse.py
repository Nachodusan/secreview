import json

from runner.parse import parse_findings

VALID = {"findings": [{"file": "A.java", "line": 10, "cwe": "CWE-89", "severity": "high",
                       "reasoning": "concatenated query", "confidence": 0.8}]}


def test_strict_json():
    o = parse_findings(json.dumps(VALID))
    assert o.ok and o.mode == "strict" and len(o.findings) == 1
    assert o.findings[0].line == 10
    assert o.normalizations == []


def test_empty_findings_is_valid():
    o = parse_findings('{"findings": []}')
    assert o.ok and o.findings == []


def test_fenced_json_is_recovered_and_recorded():
    o = parse_findings("```json\n" + json.dumps(VALID) + "\n```")
    assert o.ok and o.mode == "fenced"
    assert any("fenced" in n for n in o.normalizations)


def test_json_inside_prose_is_extracted():
    o = parse_findings("Here is my analysis:\n" + json.dumps(VALID) + "\nHope it helps {not json}")
    assert o.ok and o.mode == "extracted"


def test_strict_mode_rejects_fences():
    o = parse_findings("```json\n" + json.dumps(VALID) + "\n```", lenient=False)
    assert not o.ok and "JSON inválido" in o.error


def test_garbage_fails():
    o = parse_findings("I think there is a SQL injection on line 10.")
    assert not o.ok and o.error


def test_null_root_fails_cleanly():
    o = parse_findings("null")
    assert not o.ok and "raíz" in o.error


def test_missing_findings_key_fails():
    o = parse_findings('{"vulnerabilities": []}')
    assert not o.ok and "findings" in o.error


def test_all_items_invalid_fails():
    o = parse_findings('{"findings": [{"file": "A.java", "line_number": 3}]}')
    assert not o.ok
    assert len(o.invalid_findings) == 1


def test_partial_invalid_keeps_valid_and_records_invalid():
    data = {"findings": [VALID["findings"][0], {"file": "A.java", "cwe": "CWE-79"}]}
    o = parse_findings(json.dumps(data))
    assert o.ok and len(o.findings) == 1 and len(o.invalid_findings) == 1
    assert "line" in o.invalid_findings[0]["error"]


def test_normalizations_are_recorded():
    item = {"file": "A.java", "line": "12", "cwe": 89, "severity": "Critical", "reasoning": "x", "confidence": 85}
    o = parse_findings(json.dumps({"findings": [item]}))
    assert o.ok
    f = o.findings[0]
    assert (f.line, f.cwe, f.severity, f.confidence) == (12, "CWE-89", "high", 0.85)
    assert len(o.normalizations) == 4


def test_missing_file_uses_single_file_default():
    item = {"line": 3, "cwe": "CWE-89", "severity": "low", "reasoning": "x", "confidence": 0.5}
    o = parse_findings(json.dumps({"findings": [item]}), default_file="A.java")
    assert o.ok and o.findings[0].file == "A.java"
    o2 = parse_findings(json.dumps({"findings": [item]}))
    assert not o2.ok  # sin default: el finding es inválido


def test_out_of_range_confidence_is_invalid():
    item = {"file": "A.java", "line": 3, "cwe": "CWE-89", "severity": "low", "reasoning": "x", "confidence": 150}
    o = parse_findings(json.dumps({"findings": [item]}))
    assert not o.ok
