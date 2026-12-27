"""El corpus de rutas 2: que mida lo que dice medir, y que su holdout siga cerrado.

Existe porque no quedaba ningún conjunto congelado para juzgar un cambio del motor sobre CWE-22:
el holdout de path_traversal se gastó (D-039) y los dos de real_llm también (D-046). Este corpus
es la balanza del pase de rastreo interprocedural, y estos tests cuidan las propiedades de las
que depende esa medición. Si alguna se rompe, el corpus deja de servir, y es mejor que falle acá
que descubrirlo en un número.

Los ids del holdout NO se escriben en este archivo: se leen del lock. Un test que nombre los
casos que protege los quema igual que cualquier otro archivo.
"""

import importlib.util
import json
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parents[1]
CORPUS = RAIZ / "corpus" / "ruta2"
HERRAMIENTAS = RAIZ / "corpus_tools" / "ruta2"

def _modulo(nombre: str):
    """Importa un archivo de `corpus_tools/ruta2/` por ruta explícita.

    No se usa `sys.path` a propósito: `corpus_tools/path_traversal/` tiene su propio
    `etiquetas.py` y su propio `seleccionar.py`, y con los dos directorios en el path gana el que
    esté primero. Corriendo este archivo solo pasaba; con la suite entera, no. El proyecto ya
    tenía el problema anotado en `corpus_tools/ruta2/make_manifest.py`; acá se resuelve de raíz.
    """
    spec = importlib.util.spec_from_file_location(f"ruta2_{nombre}", HERRAMIENTAS / f"{nombre}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pytestmark = pytest.mark.skipif(not (CORPUS / "manifest.yaml").exists(),
                                reason="el corpus no está construido en este checkout")


@pytest.fixture(scope="module")
def pares():
    return yaml.safe_load((CORPUS / "manifest.yaml").read_text(encoding="utf-8"))["pares"]


@pytest.fixture(scope="module")
def lock():
    return yaml.safe_load((CORPUS / "holdout.lock").read_text(encoding="utf-8"))


# --- el holdout -------------------------------------------------------------------------

def test_el_holdout_sigue_congelado(lock):
    """Si esto falla, alguien tocó el holdout y deja de medir: hay que decirlo, no re-congelarlo."""
    ahora = _modulo("congelar").digest()
    for campo in ("labels_sha256", "manifest_pairs_sha256", "cases_sha256", "ids"):
        assert lock[campo] == ahora[campo], f"cambió {campo} del holdout congelado"


def test_el_holdout_sigue_sin_correr(lock):
    """No es un test de disciplina ajena: es el aviso de que el cupo de una corrida ya se gastó."""
    assert lock["corrido"] is None, (
        f"el holdout ya se corrió ({lock['corrido']}): no se vuelve a correr, y cualquier número "
        "nuevo sobre este conjunto no mide fuera de muestra")


def test_el_lock_dice_para_que_sirve_y_con_que_criterio(lock):
    """La lección del epílogo de D-045: el criterio se escribe nombrando la cantidad exacta.

    Si el criterio vive solo en un documento aparte, cuando se corra el holdout dentro de unos
    meses va a ser más fácil recordarlo de memoria que leerlo — y recordarlo de memoria es
    exactamente como se parafraseó mal el criterio del especialista angosto.
    """
    para = lock["para_que"]
    assert "pair_correct_strict" in para["cantidad"]
    assert len(para["pasa_si"]) == 3, "las tres condiciones tienen que cumplirse juntas"
    assert any("cero" in c for c in para["pasa_si"]), "la condición de no perder aciertos es cero"
    assert para["si_no_pasa"]
    assert lock["motor_previo"]["commit"] != "desconocido"


def test_dev_y_holdout_no_comparten_nada(pares):
    """Un repo en los dos lados haría que ajustar en dev mejore el holdout sin mérito."""
    dev = {p["id"] for p in pares if p["particion"] == "dev"}
    hold = {p["id"] for p in pares if p["particion"] == "holdout"}
    assert dev and hold and not (dev & hold)
    repos_dev = {p["repo"].lower() for p in pares if p["particion"] == "dev"}
    repos_hold = {p["repo"].lower() for p in pares if p["particion"] == "holdout"}
    assert not (repos_dev & repos_hold), f"repos compartidos: {repos_dev & repos_hold}"


def test_nada_del_codigo_nombra_un_caso_del_holdout(lock):
    """Una regla, una query o un prompt escrito mirando un id del holdout lo quemaría."""
    ids = [i.lower() for i in lock["ids"]]
    mirados = [p for d in ("agent", "codeindex", "triage", "llm_audit", "runner", "scoring",
                           "mcp_server", "prompts", "rastreo")
               if (RAIZ / d).exists()
               for p in (RAIZ / d).rglob("*") if p.suffix in {".py", ".yaml", ".yml", ".txt", ".md"}]
    culpables = [(str(p.relative_to(RAIZ)), i) for p in mirados
                 for i in ids if i in p.read_text(errors="replace").lower()]
    assert not culpables, f"el holdout aparece nombrado en: {culpables}"


def test_el_benchmark_se_niega_a_correr_el_holdout():
    """La partición se llama `cases/holdout` justamente para heredar esta reja (D-024)."""
    from runner.corpus import refuse_frozen

    with pytest.raises(ValueError):
        refuse_frozen(CORPUS / "cases" / "holdout")
    refuse_frozen(CORPUS / "cases" / "dev")  # dev no se niega


# --- el corpus entero -------------------------------------------------------------------

def test_todos_los_candidatos_estan_etiquetados_o_descartados(pares):
    """Nada se cae en silencio: los 130 candidatos están en el manifiesto o en los descartes."""
    etiquetas = _modulo("etiquetas")

    elegidos = {a["id"] for a in json.loads((HERRAMIENTAS / "elegidos.json").read_text())}
    cubiertos = set(etiquetas.PAIRS) | set(etiquetas.DISCARDS)
    assert elegidos <= cubiertos, f"sin etiquetar: {sorted(elegidos - cubiertos)}"
    descartes = yaml.safe_load((CORPUS / "discards.yaml").read_text(encoding="utf-8")) or []
    assert len(pares) + len(descartes) == len(elegidos)
    assert all(d["motivo"] for d in descartes), "un descarte sin motivo es un caso perdido"


def test_cada_par_tiene_sus_dos_mitades_y_el_ground_truth_apunta_a_algo_real(pares):
    """`load_case` falla si el ground truth apunta a un archivo o una línea que no existe."""
    from runner.corpus import load_case

    for p in pares:
        base = CORPUS / "cases" / p["particion"]
        vuln = load_case(base / f"{p['id'].lower()}-vuln")
        fixed = load_case(base / f"{p['id'].lower()}-fixed")
        assert not vuln.meta.is_clean and fixed.meta.is_clean
        assert vuln.meta.pair_id == fixed.meta.pair_id == p["id"].lower()
        # la mitad vulnerable tiene que declarar al menos un sumidero esperado, y el de la
        # parcheada tiene que estar vacío: es lo que hace que un par mida un par
        assert vuln.ground_truth and not fixed.ground_truth


def test_la_mezcla_de_corte_es_comparable_entre_dev_y_holdout(pares):
    """Si una partición fuera casi toda anterior al corte y la otra no, una diferencia entre dev
    y holdout podría ser memoria del modelo del triaje y no el pase que se quiere medir. Quedó
    medido como efecto replicado en results/llm_audit/holdout2_v2/dev_vs_holdout.md."""
    frac = {}
    for part in ("dev", "holdout"):
        sub = [p for p in pares if p["particion"] == part]
        frac[part] = sum(1 for p in sub if not p["pre_corte"]) / len(sub)
    assert abs(frac["dev"] - frac["holdout"]) < 0.25, (
        f"la mezcla de corte difiere demasiado: dev {frac['dev']:.0%}, holdout {frac['holdout']:.0%}")


def test_es_todo_cwe22_y_de_un_solo_lenguaje(pares):
    """El alcance declarado del pase es CWE-22 en Python. Un corpus que se agrande solo
    mediría flojo otra cosa sin que nadie lo decida."""
    assert {p["cwe"] for p in pares} == {"CWE-22"}
    assert all(any(f.endswith(".py") for f in p["archivos"]) for p in pares)


def test_la_seleccion_es_un_prefijo_de_lo_que_se_amplio():
    """El cupo se amplió de 90 a 130 para llegar a 20 pares de holdout. Una ampliación legítima
    deja a los primeros 90 primeros y en el mismo orden; si el orden cambió, no fue una
    ampliación sino otra tirada, y eso invalidaría el corpus."""
    seleccionar = _modulo("seleccionar").seleccionar

    advs = json.loads((HERRAMIENTAS / "candidatos.json").read_text())
    advs = list(advs.values()) if isinstance(advs, dict) else advs
    noventa, _ = seleccionar(advs, 90)
    ciento_treinta, _ = seleccionar(advs, 130)
    ids90 = [a["id"] for a in noventa]
    assert [a["id"] for a in ciento_treinta][:len(ids90)] == ids90
    guardados = [a["id"] for a in json.loads((HERRAMIENTAS / "elegidos.json").read_text())]
    assert guardados == [a["id"] for a in ciento_treinta]
