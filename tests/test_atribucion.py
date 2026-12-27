"""La reubicación de hallazgos de ruta: apuntar donde se arma, no donde se usa (D-033).

Lo que cuidan estos tests no es el número que da sobre el corpus, sino que la regla siga
siendo conservadora: si empieza a mover hallazgos que no debería, deja de ser una mejora de
atribución y pasa a ser ruido que cae en cualquier lado.
"""

from pathlib import Path

import pytest

from triage.atribucion import es_de_ruta, linea_de_composicion, mover_a_la_composicion
from triage.models import Origin


def origen(file="app.py", line=1, cwe="CWE-22") -> Origin:
    return Origin(analyzer="semgrep", file=file, line=line, cwe=cwe, severity="high",
                  confidence=0.5, reasoning="regla X", rule_id="X")


def escribir(tmp_path: Path, codigo: str) -> Path:
    (tmp_path / "app.py").write_text(codigo.lstrip("\n"), encoding="utf-8")
    return tmp_path


CASO = """
def guardar(base, nombre):
    destino = os.path.join(base, nombre)
    with open(destino, "wb") as f:
        f.write(b"x")
"""


def test_mueve_el_hallazgo_del_uso_a_la_composicion(tmp_path):
    repo = escribir(tmp_path, CASO)
    movidos_, n = mover_a_la_composicion([origen(line=3)], repo)
    assert n == 1
    assert movidos_[0].line == 2, "la línea 2 es donde se arma la ruta"


def test_la_linea_original_no_se_pierde(tmp_path):
    """El uso es lo que explica el impacto; se dice en el motivo, no se tira."""
    repo = escribir(tmp_path, CASO)
    o, _ = mover_a_la_composicion([origen(line=3)], repo)
    assert "línea 3" in o[0].reasoning
    assert "regla X" in o[0].reasoning, "el motivo original se conserva"


def test_la_linea_de_uso_queda_tambien_en_un_campo(tmp_path):
    """La prosa es para el usuario; el campo es para el pase de rastreo.

    CodeQL pone su sumidero donde la ruta se USA, no donde se arma. El pase necesita ese número
    para preguntarle por la línea correcta, y leerlo del `reasoning` sería parsear prosa.
    """
    repo = escribir(tmp_path, CASO)
    o, _ = mover_a_la_composicion([origen(line=3)], repo)
    assert o[0].line == 2 and o[0].linea_de_uso == 3


def test_sin_mover_no_hay_linea_de_uso(tmp_path):
    """No se inventa: si la atribución no movió nada, el campo queda en None."""
    repo = escribir(tmp_path, CASO)
    o, n = mover_a_la_composicion([origen(line=2)], repo)
    assert n == 0 and o[0].linea_de_uso is None
    o, n = mover_a_la_composicion([origen(line=3, cwe="CWE-89")], repo)
    assert n == 0 and o[0].linea_de_uso is None


def test_no_mueve_si_ya_esta_en_la_composicion(tmp_path):
    repo = escribir(tmp_path, CASO)
    o, n = mover_a_la_composicion([origen(line=2)], repo)
    assert n == 0 and o[0].line == 2


def test_no_toca_los_cwe_que_no_son_de_ruta(tmp_path):
    """Un CWE-89 con un join cerca no tiene nada que ver con armar rutas."""
    repo = escribir(tmp_path, CASO)
    o, n = mover_a_la_composicion([origen(line=3, cwe="CWE-89")], repo)
    assert n == 0 and o[0].line == 3


@pytest.mark.parametrize("cwe,espera", [("CWE-22", True), ("CWE-23", True), ("CWE-59", True),
                                        ("CWE-73", True), ("CWE-89", False), ("CWE-94", False),
                                        (None, False)])
def test_la_familia_de_ruta_es_la_del_corpus(cwe, espera):
    assert es_de_ruta(cwe) is espera


def test_no_cruza_a_otra_funcion(tmp_path):
    """Una composición en la función de arriba no explica esta ruta."""
    repo = escribir(tmp_path, """
def otra(base, nombre):
    destino = os.path.join(base, nombre)
    return destino

def leer(destino):
    with open(destino) as f:
        return f.read()
""")
    o, n = mover_a_la_composicion([origen(line=6)], repo)
    assert n == 0 and o[0].line == 6


def test_no_salta_mas_alla_del_limite(tmp_path):
    relleno = "\n".join(f"    x{i} = {i}" for i in range(40))
    repo = escribir(tmp_path, f"""
def guardar(base, nombre):
    destino = os.path.join(base, nombre)
{relleno}
    with open(destino, "wb") as f:
        f.write(b"x")
""")
    linea_open = 3 + 40
    o, n = mover_a_la_composicion([origen(line=linea_open)], repo)
    assert n == 0, "a 40 líneas ya no es 'la de al lado': mejor no adivinar"


def test_solo_mueve_a_una_asignacion_que_compone(tmp_path):
    """Una asignación cualquiera de la misma variable no es una composición de ruta."""
    repo = escribir(tmp_path, """
def guardar(nombre):
    destino = nombre
    with open(destino, "wb") as f:
        f.write(b"x")
""")
    o, n = mover_a_la_composicion([origen(line=3)], repo)
    assert n == 0 and o[0].line == 3


def test_toma_la_composicion_mas_cercana(tmp_path):
    repo = escribir(tmp_path, """
def guardar(base, nombre):
    destino = os.path.join(base, "viejo")
    destino = os.path.join(base, nombre)
    with open(destino, "wb") as f:
        f.write(b"x")
""")
    o, _ = mover_a_la_composicion([origen(line=4)], repo)
    assert o[0].line == 3, "la asignación que manda es la última antes del uso"


def test_un_archivo_que_no_existe_no_rompe(tmp_path):
    o, n = mover_a_la_composicion([origen(file="no_existe.py", line=9)], tmp_path)
    assert n == 0 and o[0].line == 9


@pytest.mark.parametrize("composicion", [
    'destino = os.path.join(base, nombre)',
    'destino = posixpath.join(base, nombre)',
    'destino = base.joinpath(nombre)',
    'destino = Path(base) / nombre',
    'destino = os.path.normpath(os.path.join(base, nombre))',
    'destino = os.path.abspath(base + "/" + nombre)',
])
def test_reconoce_las_formas_de_armar_una_ruta(tmp_path, composicion):
    repo = escribir(tmp_path, f"""
def guardar(base, nombre):
    {composicion}
    with open(destino, "wb") as f:
        f.write(b"x")
""")
    o, n = mover_a_la_composicion([origen(line=3)], repo)
    assert n == 1 and o[0].line == 2, f"no reconoció: {composicion}"


def test_la_funcion_de_busqueda_devuelve_none_fuera_de_rango():
    assert linea_de_composicion(["a = 1"], 0) is None
    assert linea_de_composicion(["a = 1"], 99) is None
