"""Importador de Juliet sobre fixtures chicos con las convenciones reales de la suite."""

import random
import re
from pathlib import Path

import pytest

from runner.corpus import load_case, write_case
from runner.importers.base import ImportReport
from runner.importers.clike import lex, segment_members
from runner.importers.juliet import JulietImporter, convert_testcase, parse_manifest

FIXTURES = Path(__file__).parent / "fixtures"
LEAK = re.compile(r"CWE\d|OMITBAD|OMITGOOD|INCLUDEMAIN|FLAW|\bFIX\b|G2B|B2G|(?<![A-Za-z])(bad|good)(?![a-z])|main\(")


def _pairs(src: Path, **kw):
    report = ImportReport()
    pairs = list(JulietImporter(src, per_cwe=None, **kw).iter_pairs(report))
    return pairs, report


def _line(case, loc):
    return case.files[loc.file].splitlines()[loc.line - 1].strip()


def test_manifest_parser_tolerates_stray_close_tag():
    tcs = parse_manifest(FIXTURES / "juliet_mini_java" / "manifest.xml")
    assert len(tcs) == 2
    assert [ln for ln, _ in tcs[0][0].flaws] == [46, 35]
    assert tcs[0][0].flaws[0][1] == "CWE-89"


def test_java_pair_ground_truth_and_neutral_names():
    pairs, report = _pairs(FIXTURES / "juliet_mini_java")
    assert len(pairs) == 1
    assert report.skipped["sin líneas de falla en el manifest"] == 1
    vuln, fixed = pairs[0].vulnerable, pairs[0].patched

    assert vuln.meta.cwe == ["CWE-89"] and fixed.meta.cwe == [] and fixed.meta.pair_cwe == ["CWE-89"]
    assert vuln.meta.pair_id == fixed.meta.pair_id
    assert list(vuln.files) == list(fixed.files)  # mismos nombres de archivo en el par
    (name,) = vuln.files
    assert re.fullmatch(r"Module_[0-9a-f]{6}\.java", name)

    (gt,) = vuln.ground_truth
    assert "executeQuery(\"select" in _line(vuln, gt)          # primaria: el sumidero
    assert [ _line(vuln, a) for a in gt.alternatives] == ['data = System.getenv("ADD");']  # fuente


def test_java_minimal_pair_keeps_b2g_with_same_signature():
    (pair,), _ = _pairs(FIXTURES / "juliet_mini_java")
    vuln = next(iter(pair.vulnerable.files.values()))
    fixed = next(iter(pair.patched.files.values()))
    assert pair.patched.meta.origin["variante_buena"] == "goodB2G"
    assert "public void run() throws Throwable" in vuln
    assert "public void run() throws Throwable" in fixed          # private -> public, igual que bad()
    assert "prepareStatement" in fixed and "createStatement" not in fixed
    assert "createStatement" in vuln and "prepareStatement" not in vuln
    assert fixed.count("void ") == 1 and vuln.count("void ") == 1  # una sola variante por versión
    assert "package app;" in vuln


@pytest.mark.parametrize("which", ["vulnerable", "patched"])
def test_no_label_leaks(which):
    for src in ("juliet_mini_java", "juliet_mini_c"):
        (pair,), _ = _pairs(FIXTURES / src)
        case = getattr(pair, which)
        for name, body in case.files.items():
            assert not LEAK.search(name)
            m = LEAK.search(body)
            assert m is None, f"{src}/{which}: fuga {m.group(0)!r}"
            assert "/*" not in body and "//" not in body


def test_strings_are_neutralized_identically():
    (pair,), _ = _pairs(FIXTURES / "juliet_mini_java")
    vuln = next(iter(pair.vulnerable.files.values()))
    fixed = next(iter(pair.patched.files.values()))
    assert '"<br>item(): "' in vuln and '"<br>itemB2G' not in fixed
    assert '"<br>item(): "' in fixed


def test_c_pair_uses_guards_and_keeps_shared_types():
    (pair,), _ = _pairs(FIXTURES / "juliet_mini_c")
    vuln, fixed = pair.vulnerable, pair.patched
    (gt,) = vuln.ground_truth
    assert _line(vuln, gt) == "if (SYSTEM(holder.payload) != 0)"
    assert [_line(vuln, a) for a in gt.alternatives] == ["strncat(data+dataLen, environment, 100-dataLen-1);"]
    v = next(iter(vuln.files.values()))
    f = next(iter(fixed.files.values()))
    # el struct compartido (fuera de guardas) queda en las dos versiones, renombrado igual
    assert "typedef struct _helper1" in v and "typedef struct _helper1" in f
    # la variante buena toma el nombre y la firma de bad(): sin `static`
    assert re.search(r"^void Module_[0-9a-f]{6}_run\(\)$", v, re.M)
    assert re.search(r"^void Module_[0-9a-f]{6}_run\(\)$", f, re.M)
    assert "static" not in f
    assert "strcat(data" in f and "GETENV" not in f.split("typedef")[1]
    assert pair.patched.meta.origin["variante_buena"] == "goodG2B"


def test_all_mode_keeps_every_good_variant():
    (pair,), _ = _pairs(FIXTURES / "juliet_mini_java", good_mode="all")
    fixed = next(iter(pair.patched.files.values()))
    assert "prepareStatement" in fixed and "createStatement" in fixed  # G2B y B2G
    assert "public void run()" in fixed and "helper1()" in fixed and "helper2()" in fixed


def test_roundtrip_through_disk(tmp_path):
    (pair,), _ = _pairs(FIXTURES / "juliet_mini_java")
    for case in (pair.vulnerable, pair.patched):
        d = write_case(case, tmp_path)
        loaded = load_case(d)
        assert loaded.files == case.files
        assert loaded.ground_truth == case.ground_truth
        assert loaded.meta.cwe == case.meta.cwe
        assert loaded.content_hash() == case.content_hash()


def test_segmenter_finds_java_members():
    text = (FIXTURES / "juliet_mini_java/src/testcases/CWE89_SQL_Injection/s01/"
            "CWE89_SQL_Injection__Environment_executeQuery_01.java").read_text()
    names = [m.name for m in segment_members(text, language="java") if m.kind == "function"]
    assert names == ["bad", "good", "goodG2B", "goodB2G", "main"]


def test_lexer_keeps_line_count_and_strings():
    text = 'a = "/* not a comment */"; // real\n/* multi\nline */ b = \'"\';\n'
    toks = lex(text)
    assert "".join(t.text for t in toks) == text
    kinds = [t.kind for t in toks if t.kind in ("string", "comment", "char")]
    assert kinds == ["string", "comment", "comment", "char"]


JULIET = Path(__file__).resolve().parent.parent / "data" / "juliet"


@pytest.mark.skipif(not (JULIET / "java" / "Java" / "manifest.xml").exists(), reason="Juliet no descargado")
@pytest.mark.parametrize("suite", ["java/Java", "c-cpp/C"])
def test_real_juliet_sample_has_no_leaks(suite):
    """Muestra de la suite real: sin fugas, ground truth dentro del archivo y sobre código."""
    imp = JulietImporter(JULIET / suite, per_cwe=None, flow_variants=["01", "51", "81"])
    tcs = imp.discover(ImportReport())
    random.Random(1).shuffle(tcs)
    converted = 0
    for tc in tcs[:150]:
        try:
            pair = convert_testcase(tc)
        except Exception as exc:  # SkipCase es aceptable; cualquier otra excepción es un bug
            assert type(exc).__name__ == "SkipCase", f"{tc.base}: {exc!r}"
            continue
        converted += 1
        for case in (pair.vulnerable, pair.patched):
            for body in case.files.values():
                assert not LEAK.search(body), tc.base
        for g in pair.vulnerable.ground_truth:
            for loc in g.locations():
                lines = pair.vulnerable.files[loc.file].splitlines()
                assert 1 <= loc.line <= len(lines) and lines[loc.line - 1].strip(), tc.base
    assert converted > 100


def test_testcase_cwe_comes_from_its_name_not_from_set_order(tmp_path):
    """Con dos CWE empatados en el manifest, gana el del nombre del test case. Antes se
    elegía con max() sobre un set, que depende de PYTHONHASHSEED y rompía la reproducibilidad."""
    import shutil
    src = tmp_path / "suite"
    shutil.copytree(FIXTURES / "juliet_mini_c", src)
    manifest = (src / "manifest.xml").read_text()
    extra = '      <flaw line="45" name="CWE-676: Use of Potentially Dangerous Function"/>\n    </file>'
    (src / "manifest.xml").write_text(manifest.replace("    </file>", extra, 1))
    (tc,) = JulietImporter(src).discover(ImportReport())
    assert tc.cwe == "CWE-78"
