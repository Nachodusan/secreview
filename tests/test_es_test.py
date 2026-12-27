"""La regla de "es un archivo de test", y las dos cosas que la pueden arruinar.

1. **Marcar producto como test.** Es el peor error posible acá: degradaría código real. Los casos
   que lo provocan están en `NO_SON_TEST` y vienen de pensar la regla, no de verlos fallar:
   `src/testing_utils.py`, `app/latest/handler.py`, `contest/views.py` contienen "test" y son
   producto.
2. **Cambiar el conjunto de hallazgos.** Degradar no borra. Si `separar` perdiera uno y agregara
   otro, el total daría igual y no sería lo mismo; `mismo_conjunto` lo compara elemento por
   elemento.

Y hay un tercer test que mira los corpus de verdad: si la regla marcara como test algún archivo que
tiene un sumidero de ground truth, estaría a punto de costar un acierto medido.
"""

from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from triage.es_test import es_archivo_de_test, mismo_conjunto, separar

RAIZ = Path(__file__).resolve().parents[1]

SON_TEST = [
    "tests/test_algo.py",
    "test/foo.py",
    "src/__tests__/componente.tsx",
    "spec/modelo_spec.rb",
    "simulator_tests/base_test.py",
    "paquete/testing/helpers.py",
    "test_solo.py",
    "conftest.py",
    "pkg/handler_test.go",
    "src/componente.test.ts",
    "src/componente.spec.jsx",
    "a/b/c/test_cosa.py",
]

NO_SON_TEST = [
    "src/testing_utils.py",      # contiene "testing" y es producto
    "app/latest/handler.py",     # "latest" contiene "test"
    "contest/views.py",          # "contest" contiene "test"
    "src/protester.py",
    "lib/attest.py",
    "src/test_helpers/__init__.py_not_really.py",
    "src/mitest.py",
    "cli/src/device/emulator.py",
    "src/windows_mcp/__main__.py",
]


@pytest.mark.parametrize("ruta", SON_TEST)
def test_reconoce_los_tests(ruta):
    assert es_archivo_de_test(ruta), f"no reconoció como test: {ruta}"


@pytest.mark.parametrize("ruta", NO_SON_TEST)
def test_no_marca_producto_como_test(ruta):
    """El error que más caro sale: degradar código real porque la ruta dice 'test' en el medio."""
    assert not es_archivo_de_test(ruta), f"marcó como test código de producto: {ruta}"


def test_las_rutas_de_windows_tambien():
    assert es_archivo_de_test("tests\\test_algo.py")


@dataclass
class H:
    file: str
    line: int
    cwe: str


def test_separar_no_cambia_el_conjunto():
    """La condición dura 2 del criterio: degradar no borra."""
    hs = [H("tests/test_a.py", 1, "CWE-78"), H("src/app.py", 2, "CWE-78"),
          H("src/testing_utils.py", 3, "CWE-22")]
    prod, test = separar(hs)
    assert [h.file for h in prod] == ["src/app.py", "src/testing_utils.py"]
    assert [h.file for h in test] == ["tests/test_a.py"]
    assert mismo_conjunto(hs, prod, test)


def test_ningun_sumidero_de_ground_truth_cae_en_la_regla():
    """Si la regla marcara un archivo con sumidero del ground truth, costaría un acierto medido.

    Son 305 sumideros de todos los corpus. El test los barre de los manifiestos, no de una lista
    escrita acá: un corpus nuevo entra solo.
    """
    revisados, marcados = 0, []
    for man in sorted((RAIZ / "corpus").glob("*/manifest.yaml")):
        datos = yaml.safe_load(man.read_text(encoding="utf-8"))
        casos = datos if isinstance(datos, list) else (
            datos.get("pares") or datos.get("casos") or datos.get("cases")
            or next((v for v in datos.values() if isinstance(v, list)), []))
        for c in casos:
            if not isinstance(c, dict):
                continue
            sink = c.get("sink")
            archivo = sink.get("archivo") if isinstance(sink, dict) else None
            if not archivo:
                continue
            revisados += 1
            if es_archivo_de_test(archivo):
                marcados.append((man.parent.name, c.get("id"), archivo))
    if revisados == 0:
        pytest.skip("no hay corpus con sumideros en este checkout")
    assert not marcados, f"la regla marca como test archivos con sumidero de ground truth: {marcados}"


# --- prendida en el motor (D-061) ------------------------------------------------------------

def test_el_default_del_motor_degrada_y_no_excluye():
    """El default es el que el usuario aprobó: degradar sí, excluir no."""
    from mcp_server.engine import RulesConfig

    c = RulesConfig()
    assert c.degradar_tests is True
    assert c.excluir_tests is False, "excluir es opción del cliente, nunca el default"


def _finding(archivo, linea=1):
    from mcp_server.contract import ReviewFinding, SuggestedFix

    return ReviewFinding(id=f"x{linea}", severity="medium", cwe="CWE-78", file=archivo,
                         line=linea, title="t", explanation="e",
                         fix=SuggestedFix(kind="guidance_only", guidance="g"), confidence=0.5,
                         verdict="uncertain", tier="rules")


def test_los_tests_van_al_final_y_quedan_marcados():
    from mcp_server.engine import RulesConfig, _marcar_tests

    hs = [_finding("tests/test_a.py", 1), _finding("src/app.py", 2),
          _finding("tests/test_b.py", 3), _finding("src/otro.py", 4)]
    out, notas = _marcar_tests(hs, RulesConfig())
    assert [f.file for f in out] == ["src/app.py", "src/otro.py",
                                     "tests/test_a.py", "tests/test_b.py"]
    assert [f.en_test for f in out] == [False, False, True, True]
    assert notas and "al final" in notas[0]


def test_el_orden_dentro_de_cada_grupo_no_cambia():
    """Estable: degradar no reordena lo que ya estaba."""
    from mcp_server.engine import RulesConfig, _marcar_tests

    hs = [_finding("src/z.py", 1), _finding("src/a.py", 2), _finding("tests/test_z.py", 3),
          _finding("tests/test_a.py", 4)]
    out, _ = _marcar_tests(hs, RulesConfig())
    assert [f.file for f in out] == ["src/z.py", "src/a.py",
                                     "tests/test_z.py", "tests/test_a.py"]


def test_degradar_no_pierde_ni_agrega_hallazgos():
    """La condición dura 2, ahora sobre el camino real del motor."""
    from mcp_server.engine import RulesConfig, _marcar_tests

    hs = [_finding("tests/test_a.py", 1), _finding("src/app.py", 2)]
    out, _ = _marcar_tests(hs, RulesConfig())
    assert sorted((f.file, f.line) for f in out) == sorted((f.file, f.line) for f in hs)


def test_el_tope_se_gasta_en_producto():
    """El punto de todo esto: con el tope lleno, los tests no desplazan al código de producto."""
    from mcp_server.engine import RulesConfig, _cap, _marcar_tests

    hs = [_finding(f"tests/test_{i}.py", i) for i in range(1, 6)] + \
         [_finding("src/importante.py", 99)]
    out, _ = _marcar_tests(hs, RulesConfig())
    cortados, nota = _cap(out, 2)
    assert [f.file for f in cortados] == ["src/importante.py", "tests/test_1.py"]
    assert "primeros" in nota[0], "la nota no puede prometer una prioridad que el motor no tiene"


def test_apagarlo_deja_todo_como_estaba():
    from mcp_server.engine import RulesConfig, _marcar_tests

    hs = [_finding("tests/test_a.py", 1), _finding("src/app.py", 2)]
    out, notas = _marcar_tests(hs, RulesConfig(degradar_tests=False))
    assert [f.file for f in out] == [f.file for f in hs] and not notas


def test_excluir_es_opt_in_y_lo_dice_en_la_nota():
    from mcp_server.engine import RulesConfig, _marcar_tests

    hs = [_finding("tests/test_a.py", 1), _finding("src/app.py", 2)]
    out, notas = _marcar_tests(hs, RulesConfig(excluir_tests=True))
    assert [f.file for f in out] == ["src/app.py"]
    assert "excluidos por configuración del cliente" in notas[0]
