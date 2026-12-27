"""Soporte de web: HTML con JavaScript embebido, PHP sin parser, y modo repo completo."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.candidates import BLOCK, _enclosing, is_block, select_candidates
from agent.diff import parse_unified_diff
from agent.specialists import load_specialists
from agent.whole import scan_files, synthetic_diff
from codeindex.entrypoints import load_profiles, match_file, match_text_files
from codeindex.ts_extract import extract, html_scripts

WEB = Path(__file__).parent / "fixtures" / "web_repo"


# --------------------------------------------------------------- HTML con JS embebido
def test_html_scripts_conserva_las_lineas():
    src = (WEB / "pagina.html").read_bytes()
    blank, n = html_scripts(src)
    assert len(blank) == len(src), "el reemplazo tiene que conservar los offsets"
    assert blank.count(b"\n") == src.count(b"\n"), "tiene que conservar los saltos de línea"
    assert n == 1, "solo el <script> embebido: ni el externo ni el JSON"
    assert b"innerHTML" in blank and b"lib.js" not in blank and b"no es codigo" not in blank


def test_html_facts_apuntan_a_la_linea_real():
    src = (WEB / "pagina.html").read_bytes()
    facts = extract("pagina.html", "html", src, "sha")
    lineas = src.decode().splitlines()
    assert facts.lang == "html"
    assert facts.symbols and facts.symbols[0].name == "pintar"
    assert "function pintar" in lineas[facts.symbols[0].line - 1]
    innerhtml = [a for a in facts.atoms if a.dotted.endswith("innerHTML")]
    assert innerhtml and "innerHTML" in lineas[innerhtml[0].line - 1]
    assert "bloques <script>" in (facts.error or ""), "tiene que declarar qué quedó fuera"


def test_html_sin_script_no_rompe():
    facts = extract("x.html", "html", b"<html><body>hola</body></html>", "sha")
    assert facts.symbols == [] and "sin <script>" in (facts.error or "")


def test_entrypoints_del_navegador_sobre_html():
    facts = extract("pagina.html", "html", (WEB / "pagina.html").read_bytes(), "sha")
    hits = match_file(facts, load_profiles()["frontend"])
    assert any(h.entry_type == "frontend.url" for h in hits), "location.hash es una entrada"


def test_entrypoints_de_php_por_texto():
    hits = match_text_files(WEB, ["pago.php"], load_profiles()["php_web"])
    tipos = {h.entry_type for h in hits}
    assert "php_web.request_body" in tipos, "php://input es una entrada"


# --------------------------------------------------------------- modo repo completo
def test_scan_files_omite_y_explica(tmp_path):
    (tmp_path / "ok.js").write_text("const a = 1;\n")
    (tmp_path / "min.js").write_text("var x=1;" * 300 + "\n")      # una sola línea larguísima
    (tmp_path / "gordo.js").write_text("// linea\n" * 4000)         # muchas líneas cortas
    (tmp_path / "vacio.js").write_text("")
    (tmp_path / "nota.txt").write_text("no es código\n")
    files, omitidos = scan_files(tmp_path, max_bytes=10_000)
    motivos = {o.path: o.reason for o in omitidos}
    assert files == ["ok.js"]
    assert "nota.txt" not in motivos, "lo que no es código ni se menciona"
    assert "minificado" in motivos["min.js"]
    assert "límite" in motivos["gordo.js"]
    assert "vacío" in motivos["vacio.js"]


def test_scan_files_puede_incluir_lo_ignorado_por_git(tmp_path):
    (tmp_path / ".gitignore").write_text("secreto/\n")
    (tmp_path / "publico.js").write_text("const a = 1;\n")
    (tmp_path / "secreto").mkdir()
    (tmp_path / "secreto" / "pago.php").write_text("<?php echo 1;\n")
    import subprocess
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    normal, _ = scan_files(tmp_path)
    todo, _ = scan_files(tmp_path, include_ignored=True)
    assert "secreto/pago.php" not in normal, "git no lista lo ignorado"
    assert "secreto/pago.php" in todo, "con --include-ignored sí"


def test_diff_sintetico_reconstruye_el_archivo(tmp_path):
    (tmp_path / "a.js").write_text("uno\ndos\ntres\n")
    (tmp_path / "b.php").write_text("<?php\n$x = 1;\n")
    files, _ = scan_files(tmp_path, include_ignored=True)
    fds = parse_unified_diff(synthetic_diff(tmp_path, files))
    assert {f.path for f in fds} == {"a.js", "b.php"}
    for fd in fds:
        agregadas = [t for h in fd.hunks for t in h.added]
        original = (tmp_path / fd.path).read_text().splitlines()
        assert [t for _, t in agregadas] == original, "todas las líneas, en orden"
        assert [n for n, _ in agregadas] == list(range(1, len(original) + 1)), "numeradas desde 1"
        assert not fd.deleted and not fd.binary


def test_include_filtra_y_lo_dice(tmp_path):
    (tmp_path / "a.js").write_text("const a = 1;\n")
    (tmp_path / "b.js").write_text("const b = 1;\n")
    files, omitidos = scan_files(tmp_path, include=["a.*"])
    assert files == ["a.js"]
    assert [o.path for o in omitidos] == ["b.js"] and "--include" in omitidos[0].reason


# --------------------------------------------------------------- troceado sin parser
def test_bloques_deterministas_y_acotados():
    assert _enclosing(None, 1, 1000) == (f"<block@1-{BLOCK}>", 1, BLOCK)
    assert _enclosing(None, BLOCK + 1, 1000)[1] == BLOCK + 1
    assert _enclosing(None, 5, 3) == ("<block@1-3>", 1, 3), "no puede pasarse del final"
    assert _enclosing(None, 7, 1000) == _enclosing(None, 9, 1000), "misma línea de bloque, mismo candidato"
    assert is_block("<block@1-60>") and is_block("<module>")
    assert not is_block("Checkout.submit") and not is_block("<anonymous@12>")


def test_php_sin_parser_igual_genera_candidatos():
    """PHP no tiene parser: los sumideros se detectan por patrón y el candidato es un bloque."""
    files, _ = scan_files(WEB, include_ignored=True)
    fds = parse_unified_diff(synthetic_diff(WEB, files))
    lineas = {f.path: (WEB / f.path).read_text().splitlines() for f in fds}
    spec = next(s for s in load_specialists() if s.id == "business_logic")
    cands, _ = select_candidates(spec, fds, {}, {}, lineas)
    php = [c for c in cands if c.file == "pago.php"]
    assert php, "el endpoint de pago tiene que ser candidato"
    assert is_block(php[0].function)
    assert any(t.sink_class == "precio_del_cliente" for c in php for t in c.triggers)


# --------------------------------------------------------------- especialistas nuevos
@pytest.mark.parametrize("linea,esperado", [
    ("'unit_price'  => (float)$it['unit_price'],", True),
    ("unit_price: Number(it.unit_price),", True),
    ("quantity: Number(it.quantity),", True),
    ("amount: body.amount,", True),
    ("'unit_price' => 129990,", False),          # precio del servidor: no es hallazgo
    ("const precio = 129990;", False),
    ("<span>{p.price}</span>", False),           # mostrar un precio no es cobrarlo
])
def test_precio_del_cliente_distingue_el_origen(linea, esperado):
    spec = next(s for s in load_specialists() if s.id == "business_logic")
    sink = next(s for s in spec.sinks if s.name in ("precio_del_cliente", "cantidad_del_cliente"))
    otro = next(s for s in spec.sinks if s.name == "cantidad_del_cliente")
    assert (sink.matches(linea) or otro.matches(linea)) is esperado, linea


@pytest.mark.parametrize("linea,esperado", [
    ("el.innerHTML = '<b>' + nombre + '</b>';", True),
    ("el.textContent = nombre;", False),
    ("node.insertAdjacentHTML('beforeend', html);", True),
    ("window.location.href = destino;", True),
    ("window.addEventListener('message', function(ev) {", True),
    ("localStorage.setItem('carrito', JSON.stringify(c));", True),
    ("const x = document.querySelector('#a');", False),
])
def test_sumideros_de_frontend(linea, esperado):
    spec = next(s for s in load_specialists() if s.id == "frontend")
    assert any(s.matches(linea) for s in spec.sinks) is esperado, linea


@pytest.mark.parametrize("c,php", [
    ("    system(command);", "    system($cmd);"),
    ("    fopen(filename, \"r\");", "    fopen($filename, 'r');"),
    ("    if (unlink(path) != 0) {", "    unlink($path);"),
])
def test_los_patrones_de_php_no_tocan_codigo_c(c, php):
    """Los nombres que comparten C y PHP van anclados a $: si no, cambiarían los resultados
    ya medidos sobre el corpus de Juliet (C/C++ y Java).

    Lee también los especialistas apagados (`incluir_apagados=True`), porque lo que se prueba acá
    es que **los patrones están bien escritos**, y eso vale esté el especialista prendido o no.
    `path_traversal` está apagado por default desde D-047 y sus patrones de PHP siguen existiendo:
    si alguien lo vuelve a prender, o si el triaje usa sus sumideros como catálogo (que es lo que
    hace), un patrón sin anclar rompería igual.
    """
    specs = [s for s in load_specialists(incluir_apagados=True)
             if s.id in ("injection", "path_traversal")]
    assert not any(k.matches(c) for s in specs for k in s.sinks), f"no debería matchear C: {c}"
    assert any(k.matches(php) for s in specs for k in s.sinks), f"debería matchear PHP: {php}"
