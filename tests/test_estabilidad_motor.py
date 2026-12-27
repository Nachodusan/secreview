"""Dos corridas del tier de reglas sobre el mismo código tienen que dar lo mismo.

**De dónde salió.** En la prueba de campo (D-071, D-073) una misma línea salía a veces con un
nombre de regla y a veces con otro. El diagnóstico (`results/estabilidad/criterio.md`) encontró dos
causas:

1. dos desempates del motor se quedaban con «el primero que llegó», y Semgrep no entrega siempre
   en el mismo orden;
2. Semgrep corta en silencio el análisis de flujo de una función cuando se le acaba un tiempo
   interno de reloj: con muchos archivos en paralelo, **faltan resultados al azar**. El aviso sale
   sólo por la salida de error.

Estos tests fijan el arreglo (segunda variante, `results/estabilidad/criterio_v2.md`): los
resultados de Semgrep entran siempre en el orden habitual de Semgrep, así que los desempates del
motor —que siguen siendo «el primero que llegó»— dejan de depender de la suerte; el corte se lee de
la salida de error; el archivo cortado se repite solo y sus resultados reemplazan a los de la
corrida grande; y un corte que persiste deja una nota en vez de pasar en silencio.

La primera variante desempataba por orden alfabético del nombre de la regla y le cambiaba el nombre
a 116 avisos (D-077). Hay un test que fija que eso no vuelve.

Ninguno necesita Semgrep: lo que se prueba es qué hace el motor con lo que Semgrep entrega.
"""

from __future__ import annotations

import copy
import itertools

from agent.whole import synthetic_diff
from mcp_server import engine
from triage.semgrep import CorteDeFlujo, cortes_de_flujo

NOTA = "análisis de flujo"       # la frase que busca el medidor (corpus_tools/estabilidad/medir.py)


# --- 1 · los resultados entran en el orden de Semgrep --------------------------------------------

def _resultado(archivo: str, linea: int, regla: str, col: int = 5, fin: int = 20) -> dict:
    return {"ruleId": regla, "level": "warning", "message": {"text": f"mensaje de {regla}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": archivo},
                                                "region": {"startLine": linea, "startColumn": col,
                                                           "endLine": linea, "endColumn": fin}}}]}


EN_ORDEN = [_resultado("a.py", 3, "regla-b"), _resultado("a.py", 10, "regla-a", col=2),
            _resultado("a.py", 10, "regla-a", col=9), _resultado("a.py", 10, "regla-c", col=9),
            _resultado("a.py", 10, "regla-b", col=9, fin=40), _resultado("b.py", 1, "regla-a")]


def test_el_orden_es_archivo_inicio_fin_y_nombre_de_regla():
    """El orden habitual de Semgrep. La posición manda sobre el nombre: `regla-c` va antes que
    `regla-b` cuando termina antes."""
    for permutacion in itertools.permutations(EN_ORDEN):
        sarif = engine._ordenar_como_semgrep({"runs": [{"results": list(permutacion)}]})
        assert sarif["runs"][0]["results"] == EN_ORDEN


def test_ordenar_no_mueve_nada_si_semgrep_ya_entrego_en_orden():
    sarif = {"runs": [{"results": copy.deepcopy(EN_ORDEN)}]}
    assert engine._ordenar_como_semgrep(copy.deepcopy(sarif)) == sarif


# --- 2 · el corte se lee de la salida de error --------------------------------------------------

STDERR = """\
[00.62][WARNING]: Fixpoint timeout while performing taint analysis at backend/api/v1/collections.py:25:10 [rules: 5, first: classic-py-http-param-to-code]
Scanning 400 files...
[01.11][WARNING]: Fixpoint timeout while performing svalue-propagation at ./src/con espacio/x.py:61:4
"""


def test_los_cortes_se_leen_de_la_salida_de_error():
    assert cortes_de_flujo(STDERR) == [
        CorteDeFlujo(file="backend/api/v1/collections.py", line=25, reglas=5,
                     primera_regla="classic-py-http-param-to-code"),
        CorteDeFlujo(file="src/con espacio/x.py", line=61),
    ]
    assert cortes_de_flujo("") == [] and cortes_de_flujo("Scanning 3 files\nlisto") == []


def test_un_aviso_de_corte_que_no_se_deja_leer_cuenta_igual():
    """Un corte que no se puede ubicar no es un corte que no pasó."""
    assert cortes_de_flujo("[WARNING]: Fixpoint timeout en algo con otro formato") == [CorteDeFlujo(file=None)]


# --- 3 y 4 · el archivo cortado se repite solo --------------------------------------------------

def _sarif(*resultados: tuple[str, int]) -> dict:
    return {"runs": [{
        "tool": {"driver": {"name": "Semgrep", "rules": [
            {"id": "regla-de-ruta", "properties": {"tags": ["CWE-22", "LOW CONFIDENCE"]}}]}},
        "results": [{"ruleId": "regla-de-ruta", "level": "warning", "message": {"text": "ruta controlada"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": archivo},
                                                         "region": {"startLine": linea}}}]}
                    for archivo, linea in resultados]}]}


def _repo(tmp_path):
    for nombre in ("grande.py", "chico.py"):
        (tmp_path / nombre).write_text("\n".join(f"x{i} = {i}" for i in range(1, 41)) + "\n", encoding="utf-8")
    return tmp_path, synthetic_diff(tmp_path, ["chico.py", "grande.py"])


def _config(tmp_path):
    return engine.RulesConfig(fast=True, rules=(tmp_path,), verify_fixes=False, atribuir_composicion=False,
                              max_findings=100)


def _semgrep_falso(monkeypatch, *, completo: dict, cortado: dict, solo_termina: bool):
    """La corrida grande corta `grande.py` y entrega menos; la del archivo solo, según `solo_termina`."""
    llamadas: list[list[str]] = []

    def falso(target, *, rules, timeout=600, paths=None, fast=False, cortes=None):
        llamadas.append(list(paths or []))
        corte = CorteDeFlujo(file="grande.py", line=5, reglas=1, primera_regla="regla-de-ruta")
        if paths == ["grande.py"]:
            if not solo_termina and cortes is not None:
                cortes.append(corte)
            solo = copy.deepcopy(completo)
            solo["runs"][0]["results"] = [r for r in solo["runs"][0]["results"]
                                          if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                                          == "grande.py"]
            return solo
        if cortes is not None:
            cortes.append(corte)
        return copy.deepcopy(cortado)

    monkeypatch.setattr(engine, "run_semgrep", falso)
    return llamadas


COMPLETO = _sarif(("chico.py", 3), ("grande.py", 10), ("grande.py", 20), ("grande.py", 30))
CORTADO = _sarif(("chico.py", 3), ("grande.py", 10))          # a la corrida grande le faltan dos


def _lineas(out) -> list[tuple[str, int]]:
    return sorted((f.file, f.line) for f in out.findings)


def test_el_archivo_cortado_se_repite_solo_y_sus_resultados_reemplazan_a_los_de_la_corrida_grande(
        tmp_path, monkeypatch):
    repo, diff = _repo(tmp_path)
    llamadas = _semgrep_falso(monkeypatch, completo=COMPLETO, cortado=CORTADO, solo_termina=True)
    out = engine.run_rules_tier(repo, diff, _config(tmp_path))

    assert _lineas(out) == [("chico.py", 3), ("grande.py", 10), ("grande.py", 20), ("grande.py", 30)]
    assert llamadas == [["chico.py", "grande.py"], ["grande.py"]], "una corrida grande y una del archivo solo"
    assert out.cortes_detectados == 1 and out.cortes_sin_resolver == []
    assert not [n for n in out.notes if NOTA in n], "un corte que se resolvió no ensucia la respuesta"


def test_los_resultados_del_archivo_repetido_no_se_duplican(tmp_path, monkeypatch):
    """El de la línea 10 lo dieron las dos corridas: tiene que quedar uno."""
    repo, diff = _repo(tmp_path)
    _semgrep_falso(monkeypatch, completo=COMPLETO, cortado=CORTADO, solo_termina=True)
    out = engine.run_rules_tier(repo, diff, _config(tmp_path))
    assert [o.line for o in out.origins if o.file == "grande.py"] == [10, 20, 30]


def test_un_corte_que_persiste_deja_nota_y_no_pasa_en_silencio(tmp_path, monkeypatch):
    repo, diff = _repo(tmp_path)
    llamadas = _semgrep_falso(monkeypatch, completo=COMPLETO, cortado=CORTADO, solo_termina=False)
    out = engine.run_rules_tier(repo, diff, _config(tmp_path))

    assert llamadas == [["chico.py", "grande.py"], *[["grande.py"]] * engine.REINTENTOS_POR_CORTE]
    assert [c.file for c in out.cortes_sin_resolver] == ["grande.py"]
    (nota,) = [n for n in out.notes if NOTA in n]
    assert "grande.py" in nota and "puede faltar" in nota
    # y se usa lo mejor que hay: lo del último intento con el archivo solo
    assert _lineas(out) == [("chico.py", 3), ("grande.py", 10), ("grande.py", 20), ("grande.py", 30)]


def test_sin_cortes_no_hay_segunda_corrida(tmp_path, monkeypatch):
    repo, diff = _repo(tmp_path)
    llamadas: list = []

    def falso(target, *, rules, timeout=600, paths=None, fast=False, cortes=None):
        llamadas.append(list(paths or []))
        return copy.deepcopy(COMPLETO)

    monkeypatch.setattr(engine, "run_semgrep", falso)
    out = engine.run_rules_tier(repo, diff, _config(tmp_path))
    assert llamadas == [["chico.py", "grande.py"]]
    assert out.cortes_detectados == 0 and len(out.findings) == 4


def test_el_tier_da_lo_mismo_si_semgrep_entrega_en_otro_orden(tmp_path, monkeypatch):
    """Dos reglas empatadas en la misma línea, entregadas en los dos órdenes posibles."""
    repo, diff = _repo(tmp_path)
    base = _sarif(("chico.py", 3), ("chico.py", 3))
    base["runs"][0]["tool"]["driver"]["rules"].append(
        {"id": "otra-regla-de-ruta", "properties": {"tags": ["CWE-22", "LOW CONFIDENCE"]}})
    base["runs"][0]["results"][1]["ruleId"] = "otra-regla-de-ruta"

    def tier(sarif: dict):
        monkeypatch.setattr(engine, "run_semgrep", lambda *a, **kw: copy.deepcopy(sarif))
        out = engine.run_rules_tier(repo, diff, _config(tmp_path))
        return [f.model_dump(mode="json") for f in out.findings]

    al_reves = copy.deepcopy(base)
    al_reves["runs"][0]["results"].reverse()
    uno, otro = tier(base), tier(al_reves)
    assert uno == otro and len(uno) == 1
    assert uno[0]["rule_id"] == "otra-regla-de-ruta"      # la primera en el orden de Semgrep, siempre


def test_entre_dos_conjuntos_gana_el_que_corre_primero_y_no_el_alfabeto(tmp_path, monkeypatch):
    """Lo que rompió la primera variante: con el desempate alfabético ganaba `classic-…` (del
    segundo conjunto) sobre `py-…` (del primero), y 116 avisos cambiaban de nombre. El desempate
    es el de siempre: gana la regla del conjunto que corre primero."""
    repo, diff = _repo(tmp_path)
    primero, segundo = tmp_path / "primero", tmp_path / "segundo"

    def sarif_de(regla: str) -> dict:
        s = _sarif(("chico.py", 3))
        s["runs"][0]["tool"]["driver"]["rules"][0]["id"] = regla
        s["runs"][0]["results"][0]["ruleId"] = regla
        return s

    def falso(target, *, rules, timeout=600, paths=None, fast=False, cortes=None):
        return sarif_de("py-regla-escrita-a-mano" if rules == primero else "classic-py-regla-generica")

    monkeypatch.setattr(engine, "run_semgrep", falso)
    config = engine.RulesConfig(fast=True, rules=(primero, segundo), verify_fixes=False,
                                atribuir_composicion=False, max_findings=100)
    out = engine.run_rules_tier(repo, diff, config)
    (hallazgo,) = out.findings
    assert hallazgo.rule_id == "py-regla-escrita-a-mano"
