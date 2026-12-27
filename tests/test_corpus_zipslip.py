"""El corpus de zip-slip: que mida lo que dice medir, y que su holdout siga cerrado.

Existe porque el conteo del paso 1 dio **cero** pares nuevos con las reglas de exclusión
vigentes (`results/zipslip/conteo.md`): el zip-slip de Python vive en los pocos proyectos que
extraen comprimidos y esos ya entraron a los corpus anteriores. La balanza se armó aflojando la
regla de repositorio —mismo repo, archivo distinto, comprobable en máquina— y prestando los 23
pares de extracción que ya estaban etiquetados a mano en los otros cuatro corpus.

Ese armado tiene tres propiedades que no se pueden perder, y cada una tiene su test acá:

  1. el holdout sigue congelado y sin correr;
  2. correrlo **gasta también** los holdouts de los corpus que prestaron pares, y el lock lo dice
     con nombre y apellido;
  3. los casos prestados son copias, así que si el original se mueve hay que enterarse.

Los ids del holdout NO se escriben en este archivo: se leen del lock. Un test que nombre los
casos que protege los quema igual que cualquier otro archivo.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parents[1]
CORPUS = RAIZ / "corpus" / "zipslip"
HERRAMIENTAS = RAIZ / "corpus_tools" / "zipslip"


def _modulo(nombre: str):
    """Importa un archivo de `corpus_tools/zipslip/` por ruta explícita.

    No se usa `sys.path`: hay un `etiquetas.py` y un `seleccionar.py` en cuatro directorios de
    `corpus_tools/`, y con todos en el path gana el que esté primero. Es el mismo cuidado que
    `tests/test_corpus_ruta2.py`.
    """
    spec = importlib.util.spec_from_file_location(f"zipslip_{nombre}", HERRAMIENTAS / f"{nombre}.py")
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


# --- el holdout -----------------------------------------------------------------------------

def test_el_holdout_sigue_congelado(lock):
    """Si esto falla, alguien tocó el holdout y deja de medir: hay que decirlo, no re-congelarlo."""
    ahora = _modulo("congelar").digest()
    for campo in ("labels_sha256", "seleccion_sha256", "manifest_pairs_sha256", "cases_sha256", "ids"):
        assert lock[campo] == ahora[campo], f"cambió {campo} del holdout congelado"


def test_el_holdout_sigue_sin_correr(lock):
    assert lock["corrido"] is None, (
        f"el holdout ya se corrió ({lock['corrido']}): no se vuelve a correr, y cualquier número "
        "nuevo sobre este conjunto no mide fuera de muestra")


def test_el_lock_declara_que_otros_holdouts_gasta(lock, pares):
    """La propiedad que este corpus tiene y los otros no: 10 de sus 15 pares de holdout son
    prestados de holdouts ajenos, dos de ellos sin gastar y jueces de otro trabajo. Correr este
    holdout los gasta. Si el lock no lo dijera, alguien lo correría sin saber qué está gastando.
    """
    assert lock["gasta_tambien"], "el lock no declara qué otros holdouts gasta"
    origenes = {p["origen"] for p in pares
                if str(p["particion"]).startswith("holdout") and p.get("prestado")}
    for corpus in origenes:
        assert any(corpus in g for g in lock["gasta_tambien"]), \
            f"el holdout presta pares de {corpus} y el lock no lo declara"
    for gid, corpus in lock["prestados"].items():
        assert (RAIZ / "corpus" / corpus / "manifest.yaml").exists(), \
            f"{gid} dice venir de {corpus}, que no existe"


def test_el_lock_dice_con_que_criterio_se_juzga(lock):
    """La lección del epílogo de D-045: el criterio se escribe nombrando la cantidad exacta.

    Si vive sólo en un documento aparte, cuando el holdout se corra dentro de unos meses va a ser
    más fácil recordarlo de memoria que leerlo, y recordarlo de memoria es exactamente como se
    parafraseó mal el criterio del especialista angosto. Acá se exige además que el criterio del
    lock sea **el mismo** que el del script, para que no se puedan separar.
    """
    para = lock["para_que"]
    assert "recall" in para["cantidad"] and "dev" in para["cantidad"]
    assert len(para["pasa_si"]) == 3, "las tres condiciones tienen que cumplirse juntas"
    assert any("al menos 2" in c for c in para["pasa_si"]), "la cantidad que decide es +2 pares"
    assert any("cero" in c for c in para["pasa_si"]), "el canario de ruido es cero"
    assert para["si_no_pasa"] and para["mecanismo"] and para["techo_predicho"]
    assert (RAIZ / para["documento"]).is_file(), f"el criterio dice vivir en {para['documento']}"
    assert para == _modulo("congelar").PARA_QUE, \
        "el criterio del lock y el del script no coinciden: uno de los dos se editó solo"


def test_el_criterio_se_escribio_antes_de_la_primera_medicion():
    """Un criterio commiteado después del primer número no es un criterio, es una explicación.

    No se puede comprobar contra el futuro, así que se comprueba lo que sí es verificable hoy: que
    todavía no exista ningún resultado de medición sobre este corpus. Cuando el paso 5 corra, este
    test pasa a exigir lo de siempre al revés: que el commit del criterio sea anterior.
    """
    git = subprocess.run(["git", "log", "--format=%H", "-1", "--", "corpus/zipslip/criterio.md"],
                         cwd=RAIZ, capture_output=True, text=True).stdout.strip()
    resultados = sorted((RAIZ / "results" / "zipslip").glob("dev_*"))
    if not resultados:
        return  # todavía no se midió: nada que comprobar
    assert git, "hay resultados de medición y el criterio no está commiteado"
    for r in resultados:
        anterior = subprocess.run(
            ["git", "log", "--format=%H", "-1", "--", str(r.relative_to(RAIZ))],
            cwd=RAIZ, capture_output=True, text=True).stdout.strip()
        if not anterior:
            continue
        es_ancestro = subprocess.run(["git", "merge-base", "--is-ancestor", git, anterior],
                                     cwd=RAIZ, capture_output=True, text=True).returncode
        assert es_ancestro == 0, (
            f"el criterio ({git[:7]}) no es anterior al resultado {r.name} ({anterior[:7]}): "
            "la vara se escribió después de ver el número")


def test_el_lock_declara_los_casos_que_no_son_ciegos(lock):
    """Un caso que dejó de ser una prueba a ciegas tiene que decirlo, no desaparecer.

    Al etiquetar `GHSA-w75w` se vio que la lista de contención del proyecto cuenta
    `os.path.commonprefix` como contención y no lo es. La predicción quedó escrita antes de medir;
    el caso se queda en el holdout porque es un zip-slip real y sacarlo sería fabricar el corpus.
    """
    assert lock["no_ciegos"], "el lock no declara ningún caso no ciego, y hay uno"
    for gid, motivo in lock["no_ciegos"].items():
        assert gid in lock["ids"], f"{gid} se declara no ciego y no está en el holdout"
        assert len(motivo) > 80, f"el motivo de {gid} no explica nada"


def test_la_regla_es_anterior_al_corpus(lock):
    """Lo único que prueba que las reglas no están ajustadas a estos casos: el orden de los
    commits. El lock nombra el commit de las reglas; acá se comprueba que exista, que sea
    ancestro de HEAD y que haya tocado el cajón experimental.
    """
    sha = lock["regla_previa"]["commit"]
    def git(*args):
        return subprocess.run(["git", *args], cwd=RAIZ, capture_output=True, text=True)
    assert git("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0, \
        f"el commit de las reglas ({sha}) no existe en este repo"
    assert git("merge-base", "--is-ancestor", sha, "HEAD").returncode == 0, \
        f"el commit de las reglas ({sha}) no es ancestro de HEAD"
    tocados = git("show", "--name-only", "--format=", sha).stdout.split()
    assert "triage/semgrep_rules_experimental/python.yaml" in tocados, \
        f"{sha} no tocó el cajón experimental: el lock nombra el commit equivocado"


def test_dev_y_holdout_no_comparten_nada(pares):
    por_part: dict[str, list[dict]] = {}
    for p in pares:
        por_part.setdefault(p["particion"], []).append(p)
    claves = {part: ({p["id"] for p in ps},
                     {str(p["repo"]).lower() for p in ps if p.get("repo")},
                     {p["commit_arreglo"] for p in ps if p.get("commit_arreglo")})
              for part, ps in por_part.items()}
    partes = sorted(claves)
    for i, a in enumerate(partes):
        for b in partes[i + 1:]:
            for qué, ka, kb in zip(("ids", "repos", "commits"), claves[a], claves[b]):
                assert not (ka & kb), f"{a} y {b} comparten {qué}: {sorted(ka & kb)[:5]}"


def test_nada_del_codigo_nombra_un_caso_del_holdout(lock):
    """Nombrar un caso del holdout en una regla, en el motor o en un test lo quema."""
    agujas = [gid.lower() for gid in lock["ids"]]
    archivos = [f for d in ("triage", "llm_audit", "mcp_server", "agent", "rastreo", "tests")
                for f in (RAIZ / d).rglob("*")
                if f.suffix in (".py", ".yaml", ".yml", ".ql", ".qll")
                and "__pycache__" not in f.parts and f.name != Path(__file__).name]
    hits = []
    for f in archivos:
        texto = f.read_text(encoding="utf-8", errors="replace").lower()
        hits += [f"{f.relative_to(RAIZ)}: {a}" for a in agujas if a in texto]
    assert not hits, "referencias a casos del holdout:\n" + "\n".join(hits)


# --- las etiquetas y los casos ---------------------------------------------------------------

def test_todos_los_candidatos_estan_etiquetados_o_descartados():
    """Un candidato que no está ni etiquetado ni descartado es un caso que se perdió en silencio."""
    etiquetas = _modulo("etiquetas")
    elegidos = json.loads((HERRAMIENTAS / "elegidos.json").read_text(encoding="utf-8"))
    ids = {e["id"] for e in elegidos["nuevos"]}
    cubiertos = set(etiquetas.PAIRS) | set(etiquetas.DISCARDS)
    assert ids == cubiertos, (f"sin decidir: {sorted(ids - cubiertos)}; "
                             f"decididos y no elegidos: {sorted(cubiertos - ids)}")
    assert not (set(etiquetas.PAIRS) & set(etiquetas.DISCARDS)), "un id está etiquetado y descartado"


def test_cada_par_tiene_sus_dos_mitades_y_el_ground_truth_apunta_a_algo_real(pares):
    for p in pares:
        base = CORPUS / "cases" / p["particion"]
        for sufijo in ("vuln", "fixed"):
            caso = base / f"{p['id'].lower()}-{sufijo}"
            assert caso.is_dir(), f"falta la mitad {sufijo} de {p['id']}"
        gt = yaml.safe_load((base / f"{p['id'].lower()}-vuln" / "ground_truth.yaml").read_text(encoding="utf-8"))
        assert gt, f"{p['id']}: la mitad vulnerable no tiene ground truth"
        for entrada in gt:
            archivo = base / f"{p['id'].lower()}-vuln" / "code" / entrada["archivo"]
            assert archivo.is_file(), f"{p['id']}: el ground truth apunta a {entrada['archivo']}, que no está"
            lineas = archivo.read_text(encoding="utf-8").splitlines()
            assert 1 <= entrada["linea"] <= len(lineas), \
                f"{p['id']}: la línea {entrada['linea']} no existe en {entrada['archivo']}"
        fixed = yaml.safe_load((base / f"{p['id'].lower()}-fixed" / "ground_truth.yaml").read_text(encoding="utf-8"))
        assert not fixed, f"{p['id']}: la mitad parcheada no puede tener ground truth"


def test_los_prestados_no_se_movieron_de_su_corpus(pares):
    """Los casos prestados son copias. Si el original cambia, la copia miente y hay que saberlo."""
    sha256_dir = _modulo("armar").sha256_dir
    for p in pares:
        if not p.get("prestado"):
            continue
        for caso in p["casos"]:
            origen = RAIZ / p["copiado_de"] / caso["caso"]
            assert origen.is_dir(), f"{p['id']}: desapareció el original {origen.relative_to(RAIZ)}"
            assert sha256_dir(origen) == caso["sha256_origen"], (
                f"{p['id']}: el caso original {caso['caso']} cambió desde que se copió; "
                "volver a armar el corpus y declarar el cambio")


def test_cada_par_declara_contenedor_y_de_donde_sale(pares):
    """El contenedor es lo que permite reportar el recall restringido a zip/tar, que es el
    subconjunto que la regla nueva puede ver. Sin eso el número no se puede leer.
    """
    for p in pares:
        assert p.get("contenedor"), f"{p['id']} no declara contenedor"
        assert p.get("contenedor_fuente") in ("arreglo", "titulo"), \
            f"{p['id']} no dice de dónde sale su contenedor"
        if not p.get("prestado"):
            assert p["contenedor_fuente"] == "arreglo", \
                f"{p['id']} es nuevo: su contenedor sale del arreglo leído, no del título"
            assert p["forma"] in ("nombre_de_miembro", "contenido_de_miembro", "contencion_evitable"), \
                f"{p['id']} declara una forma que no está en la taxonomía: {p.get('forma')}"


def test_es_todo_python_y_de_la_misma_clase(pares):
    for p in pares:
        assert p["clase"] == "zipslip", f"{p['id']} no es de la clase del corpus"
        for a in p.get("archivos") or []:
            assert a.endswith(".py"), f"{p['id']} tiene un archivo que no es Python: {a}"


def test_el_manifiesto_y_los_casos_en_disco_coinciden(pares):
    """Un caso en disco que no está en el manifiesto se mediría sin ground truth declarado."""
    del_manifiesto = {f"{p['id'].lower()}-{s}" for p in pares for s in ("vuln", "fixed")}
    en_disco = {d.name for part in ("dev", "holdout", "holdout2")
                for d in (CORPUS / "cases" / part).iterdir()
                if (CORPUS / "cases" / part).is_dir() and d.is_dir()}
    assert en_disco == del_manifiesto, (
        f"sobran en disco: {sorted(en_disco - del_manifiesto)}; "
        f"faltan en disco: {sorted(del_manifiesto - en_disco)}")


def test_el_lock_no_se_puede_reescribir_sin_querer():
    """`congelar.py` corrido dos veces tiene que negarse: volver a congelar es descongelar.

    Con `sys.executable` y no con una ruta escrita a mano: la primera versión de este test tenía
    el `.venv` de una máquina, así que en cualquier otra —y en CI— habría fallado por el intérprete
    y no por lo que mide. Lo encontró `test_no_hay_rutas_de_esta_maquina_en_lo_commiteado`.
    """
    out = subprocess.run([sys.executable, "-m", "corpus_tools.zipslip.congelar"],
                         cwd=RAIZ, capture_output=True, text=True)
    assert out.returncode != 0 and "ya existe" in (out.stdout + out.stderr), \
        "congelar.py se dejó correr con el lock ya escrito"


def test_los_hashes_del_lock_son_de_verdad(lock):
    """Un hash que no se puede recalcular no prueba nada."""
    etiquetas = (HERRAMIENTAS / "etiquetas.py").read_bytes()
    assert lock["labels_sha256"] == hashlib.sha256(etiquetas).hexdigest()
