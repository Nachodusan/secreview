"""El corpus de path traversal: que mida lo que dice medir, y que su holdout siga cerrado.

Existe por D-032: con los diez CWE-22 de real_llm ningún arreglo del motor se puede medir,
porque cualquier filtro mueve dos o tres casos. Estos tests cuidan las propiedades de las que
depende esa medición; si alguna se rompe, el corpus deja de servir y es mejor que falle acá
que descubrirlo en un número.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parents[1]
CORPUS = RAIZ / "corpus" / "path_traversal"
HERRAMIENTAS = RAIZ / "corpus_tools" / "path_traversal"

pytestmark = pytest.mark.skipif(not (CORPUS / "manifest.yaml").exists(),
                                reason="el corpus no está construido en este checkout")


@pytest.fixture(scope="module")
def manifest():
    return yaml.safe_load((CORPUS / "manifest.yaml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def pares(manifest):
    return manifest["pares"]


def _etiquetas():
    sys.path.insert(0, str(HERRAMIENTAS))
    import etiquetas
    assert Path(etiquetas.__file__).parent == HERRAMIENTAS
    return etiquetas


# --- el holdout -------------------------------------------------------------------------


def test_el_holdout_sigue_congelado():
    """Si esto falla, alguien tocó el holdout y deja de medir: hay que decirlo, no re-congelarlo."""
    sys.path.insert(0, str(HERRAMIENTAS))
    from congelar_holdout import digest

    lock = yaml.safe_load((CORPUS / "holdout.lock").read_text(encoding="utf-8"))
    ahora = digest()
    for campo in ("labels_sha256", "manifest_pairs_sha256", "cases_sha256", "ids"):
        assert lock[campo] == ahora[campo], f"cambió {campo} del holdout congelado"


def test_dev_y_holdout_no_comparten_nada(pares):
    """Un repo en los dos lados haría que ajustar en dev mejore el holdout sin mérito."""
    dev = {p["id"] for p in pares if p["particion"] == "dev"}
    hold = {p["id"] for p in pares if p["particion"] == "holdout"}
    assert dev and hold and not (dev & hold)
    repos_dev = {p["repo"] for p in pares if p["particion"] == "dev"}
    repos_hold = {p["repo"] for p in pares if p["particion"] == "holdout"}
    assert not (repos_dev & repos_hold), f"repos compartidos: {repos_dev & repos_hold}"


def test_nada_del_codigo_nombra_un_caso_del_holdout():
    """Una regla o un prompt escrito mirando un id del holdout lo quemaría."""
    lock = yaml.safe_load((CORPUS / "holdout.lock").read_text(encoding="utf-8"))
    ids = [i.lower() for i in lock["ids"]]
    mirados = [p for d in ("agent", "codeindex", "triage", "llm_audit", "runner", "scoring",
                           "mcp_server", "prompts")
               for p in (RAIZ / d).rglob("*") if p.suffix in {".py", ".yaml", ".yml", ".txt", ".md"}]
    culpables = [(p.relative_to(RAIZ), i) for p in mirados
                 for i in ids if i in p.read_text(errors="replace").lower()]
    assert not culpables, f"el holdout aparece nombrado en: {culpables}"


def test_el_benchmark_del_mcp_se_niega_a_correr_el_holdout():
    from mcp_server.evaluate import refuse_frozen

    refuse_frozen(CORPUS / "cases" / "dev")          # dev se puede
    with pytest.raises(ValueError, match="congelado"):
        refuse_frozen(CORPUS / "cases" / "holdout")  # el holdout no


# --- el ground truth --------------------------------------------------------------------


def test_cada_par_tiene_sus_dos_mitades(pares):
    for p in pares:
        base = CORPUS / "cases" / p["particion"] / p["id"].lower()
        for sufijo in ("-vuln", "-fixed"):
            assert (Path(f"{base}{sufijo}") / "meta.yaml").exists(), f"falta {base}{sufijo}"


def test_la_linea_del_sink_existe_y_no_esta_vacia(pares):
    """Un sink en una línea en blanco sería un falso negativo garantizado para cualquiera."""
    for p in pares:
        caso = CORPUS / "cases" / p["particion"] / f"{p['id'].lower()}-vuln"
        lineas = (caso / "code" / p["sink"]["archivo"]).read_text(errors="replace").splitlines()
        n = p["sink"]["linea"]
        assert 1 <= n <= len(lineas), f"{p['id']}: la línea {n} no existe"
        assert lineas[n - 1].strip(), f"{p['id']}: la línea {n} está vacía"


def test_el_sink_opera_sobre_una_ruta(pares):
    """La convención del corpus, verificada: ver el encabezado de etiquetas.py.

    No es una regla del motor: es la definición de qué se etiquetó. Si entra una línea que no
    toca una ruta, el ground truth deja de ser lo que dice ser.
    """
    opera = re.compile(
        r"\bopen\(|\.open\(|os\.path\.|osp\.|posixpath\.|Path\(|\bresolve\(|joinpath|"
        r"extractall|_extract_member|write_text|read_text|read_bytes|write_bytes|"
        r"unlink|rename|makedirs|mkdir|chmod|lstat|glob|scandir|walk|"
        r"sqlite3\.connect|FileResponse|send_file|send_from_directory|"
        r"relative_path|build_index_from_tree|Repo\.init|/ ")
    malas = []
    for p in pares:
        caso = CORPUS / "cases" / p["particion"] / f"{p['id'].lower()}-vuln"
        s = (caso / "code" / p["sink"]["archivo"]).read_text(errors="replace").splitlines()[p["sink"]["linea"] - 1]
        if not opera.search(s):
            malas.append((p["id"], s.strip()[:60]))
    assert not malas, f"sinks que no operan sobre una ruta: {malas}"


def test_las_alternativas_tambien_existen(pares):
    for p in pares:
        caso = CORPUS / "cases" / p["particion"] / f"{p['id'].lower()}-vuln"
        for alt in p["alternativas"]:
            lineas = (caso / "code" / alt["archivo"]).read_text(errors="replace").splitlines()
            assert 1 <= alt["linea"] <= len(lineas), f"{p['id']}: alternativa {alt} fuera de rango"
            assert lineas[alt["linea"] - 1].strip(), f"{p['id']}: alternativa {alt} vacía"


def test_la_mitad_corregida_no_declara_cwe(pares):
    """Si la versión parcheada trajera el CWE, el scoring la contaría como vulnerable."""
    for p in pares:
        meta = yaml.safe_load(
            (CORPUS / "cases" / p["particion"] / f"{p['id'].lower()}-fixed" / "meta.yaml").read_text())
        assert meta["cwe"] == [], f"{p['id']}-fixed declara CWE"
        assert meta["cwe_del_par"] == [p["cwe"]]


# --- la selección -----------------------------------------------------------------------


def test_todos_los_candidatos_quedaron_etiquetados_o_descartados():
    """Nada se cae en silencio: 60 candidatos, 60 decisiones con su motivo."""
    etiquetas = _etiquetas()
    cand = {a["id"] for a in json.loads((HERRAMIENTAS / "candidatos.json").read_text())}
    decididos = set(etiquetas.PAIRS) | set(etiquetas.DISCARDS)
    assert cand == decididos, f"sin decidir: {cand - decididos}; de más: {decididos - cand}"
    assert not (set(etiquetas.PAIRS) & set(etiquetas.DISCARDS))


def test_ningun_caso_se_solapa_con_el_corpus_real_llm():
    """Reusar un id que vive en un holdout de real_llm lo contaminaría."""
    excluidos = {i.upper() for i in json.loads((HERRAMIENTAS / "excluidos.json").read_text())}
    etiquetas = _etiquetas()
    usados = {i.upper() for i in set(etiquetas.PAIRS) | set(etiquetas.DISCARDS)}
    assert not (usados & excluidos)


def test_todos_los_casos_son_posteriores_al_corte_de_entrenamiento(pares):
    """Un arreglo anterior al corte pudo quedar memorizado: acertarlo mediría memoria."""
    assert all(not p["pre_corte"] for p in pares)


def test_la_particion_sale_del_hash_y_no_de_la_mano(pares):
    sys.path.insert(0, str(HERRAMIENTAS))
    from seleccionar import particion

    for p in pares:
        assert p["particion"] == particion(p["repo"]), f"{p['id']} no está en la partición que le toca"


def test_ningun_repositorio_aporta_mas_de_dos_casos(pares):
    from collections import Counter

    exceso = {r: n for r, n in Counter(p["repo"] for p in pares).items() if n > 2}
    assert not exceso, f"repos sobrerrepresentados: {exceso}"


def test_hay_bastante_mas_ground_truth_que_en_real_llm(pares):
    """La razón de ser del corpus: con 10 no se podía medir nada (D-032)."""
    assert len(pares) >= 30, f"solo {len(pares)} pares: no alcanza para medir un arreglo"


def test_el_holdout_ya_se_gasto_y_quedo_registrado():
    """Una vez corrido, el lock tiene que decir CON QUÉ se corrió, y el corredor negarse a repetir.

    El registro se escribe antes de medir, así que no puede estar ajustado al resultado: es la
    única garantía de que el motor que se midió es el que dice que se midió.
    """
    lock = yaml.safe_load((CORPUS / "holdout.lock").read_text(encoding="utf-8"))
    corrido = lock.get("corrido")
    assert corrido, "el holdout todavía no se corrió"
    for campo in ("fecha", "modelo", "herramienta", "reglas_sha256", "conjunto_de_reglas"):
        assert corrido.get(campo), f"el registro de la corrida no dice {campo}"
    assert len(corrido["reglas_sha256"]) == 64


def test_el_corredor_del_holdout_se_niega_a_repetir(monkeypatch):
    # syspath_prepend y no sys.path.insert: `corpus_tools/path_traversal` y
    # `corpus_tools/real_llm` tienen módulos con el mismo nombre (fetch_advisories), así que
    # dejar este directorio al frente del path le cambia el import a otros tests.
    monkeypatch.syspath_prepend(str(HERRAMIENTAS))
    monkeypatch.delitem(sys.modules, "correr_holdout", raising=False)
    from correr_holdout import main

    with pytest.raises(SystemExit, match="ya se corrió"):
        main(["--i-know-this-is-final"])


def test_evaluate_sigue_negandose_por_default():
    """La puerta nueva es explícita: sin pedirla, el benchmark sigue sin poder tocar un set congelado."""
    import inspect

    from mcp_server.evaluate import evaluate

    firma = inspect.signature(evaluate)
    assert firma.parameters["permitir_congelado"].default is False
