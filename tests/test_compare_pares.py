"""La significancia por par: la unidad que corresponde al uso de pre-commit (D-030).

Un caso suelto es media mitad de un cambio: un archivo que hay que marcar, o un archivo
donde hay que callarse. Contarlos sueltos le da el mismo peso a las dos mitades. Un agente
antes de commitear ve el cambio entero, y la herramienta le sirve si acierta las dos mitades
del mismo cambio. Estos tests fijan esa cuenta y el piso del p-valor que la acompaña.
"""

from datetime import datetime, timezone

import pytest

from runner.records import CorpusRecord, ModelRecord, PromptRecord, RunConfig, RunRecord
from scoring.report import pair_correct_map, render_compare
from scoring.stats import mcnemar_exact
from tests.conftest import case_result, expected, finding


def _run(run_id: str, cases: list) -> RunRecord:
    n_clean = sum(1 for c in cases if c.is_clean)
    return RunRecord(
        run_id=run_id, created_at=datetime.now(timezone.utc).isoformat(), tool_version="t",
        corpus=CorpusRecord(path="corpus/sintetico", hash="h", n_cases=len(cases),
                            n_vulnerable=len(cases) - n_clean, n_clean=n_clean),
        model=ModelRecord(name=run_id, digest="d"), prompt=PromptRecord(id="p", sha256="s", path="prompts/p.txt"),
        config=RunConfig(json_mode="schema"), wall_seconds=1.0, cases=cases,
    )


def _par(pid: str, *, marca_vuln: bool, ruido_en_limpio: bool) -> list:
    """Un par: la mitad vulnerable con o sin su TP, la parcheada con o sin ruido."""
    return [
        case_result(f"{pid}-vuln", gt=[expected(20)],
                    preds=[finding(20)] if marca_vuln else [], pair=pid, role="vulnerable"),
        case_result(f"{pid}-fixed", preds=[finding(20)] if ruido_en_limpio else [],
                    pair=pid, role="parcheado", pair_cwe=["CWE-89"]),
    ]


def test_un_par_acierta_solo_si_acierta_las_dos_mitades():
    cases = (_par("ok", marca_vuln=True, ruido_en_limpio=False)
             + _par("se_le_pasa", marca_vuln=False, ruido_en_limpio=False)
             + _par("grita_al_limpio", marca_vuln=True, ruido_en_limpio=True)
             + _par("peor", marca_vuln=False, ruido_en_limpio=True))
    pares = pair_correct_map(_run("r", cases), tolerance=3)
    assert pares == {"ok": True, "se_le_pasa": False, "grita_al_limpio": False, "peor": False}


def test_un_par_al_que_le_falta_una_mitad_no_se_cuenta():
    """Media verdad no es media nota: sin la parcheada no hay nada que decir del par."""
    cases = _par("completo", marca_vuln=True, ruido_en_limpio=False)
    cases.append(case_result("huerfano-vuln", gt=[expected(20)], preds=[finding(20)],
                             pair="huerfano", role="vulnerable"))
    assert set(pair_correct_map(_run("r", cases), tolerance=3)) == {"completo"}


@pytest.mark.parametrize("estado", ["parse_error", "call_error"])
def test_un_error_en_cualquiera_de_las_dos_mitades_saca_el_par(estado):
    """Mismo criterio que compute_metrics: sin predicción que juzgar, el par no se puntúa.

    Si un error contara como "limpio sin findings", la mitad parcheada acertaría gratis.
    """
    cases = _par("roto", marca_vuln=True, ruido_en_limpio=False)
    cases[1] = case_result("roto-fixed", status=estado, pair="roto", role="parcheado",
                           pair_cwe=["CWE-89"])
    assert pair_correct_map(_run("r", cases), tolerance=3) == {}


def test_la_tolerancia_de_linea_se_respeta():
    cases = [
        case_result("p-vuln", gt=[expected(20)], preds=[finding(22)], pair="p", role="vulnerable"),
        case_result("p-fixed", pair="p", role="parcheado", pair_cwe=["CWE-89"]),
    ]
    run = _run("r", cases)
    assert pair_correct_map(run, tolerance=3) == {"p": True}
    assert pair_correct_map(run, tolerance=1) == {"p": False}, "fuera de tolerancia no es TP"


def test_la_tabla_de_pares_sale_en_el_compare_y_reproduce_la_cuenta():
    a = _run("a", _par("x", marca_vuln=True, ruido_en_limpio=True)
             + _par("y", marca_vuln=True, ruido_en_limpio=False))
    # b calla el ruido del par x: gana un par y no pierde ninguno
    b = _run("b", _par("x", marca_vuln=True, ruido_en_limpio=False)
             + _par("y", marca_vuln=True, ruido_en_limpio=False))
    md = render_compare([a, b])
    assert "## Significancia (pares completos)" in md
    assert "| Pares que acierta | 1/2 | 2/2 |" in md
    assert "| B | 0 | 1 |" in md


def test_el_piso_del_p_valor_se_declara_cuando_el_n_no_alcanza():
    """Con pocos discordantes, un cambio que no rompa nada tampoco puede cruzar 0,05.

    Decir solo "no significativo" haría pasar por ruido un resultado monótono. La lectura
    tiene que decir cuál era el mínimo posible.
    """
    a = _run("a", _par("x", marca_vuln=True, ruido_en_limpio=True))
    b = _run("b", _par("x", marca_vuln=True, ruido_en_limpio=False))
    md = render_compare([a, b])
    assert "el p minimo posible es" in md
    assert mcnemar_exact(0, 1) == pytest.approx(1.0)


def test_pares_identicos_se_dicen_identicos_y_no_como_falta_de_evidencia():
    a = _run("a", _par("x", marca_vuln=True, ruido_en_limpio=False))
    b = _run("b", _par("x", marca_vuln=True, ruido_en_limpio=False))
    md = render_compare([a, b])
    assert "identicos: ningun par cambia de resultado" in md


def test_sin_pares_en_el_corpus_la_tabla_no_aparece():
    """Juliet y los corpus de pares tienen pares; un corpus sin pares no debe inventar una tabla vacía."""
    cases = [case_result("suelto", gt=[expected(20)], preds=[finding(20)])]
    a, b = _run("a", cases), _run("b", cases)
    assert "## Significancia (pares completos)" not in render_compare([a, b])
