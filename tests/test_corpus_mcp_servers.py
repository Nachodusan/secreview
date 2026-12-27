"""El corpus de servidores MCP: que mida lo que dice medir, y que su holdout siga cerrado.

Existe porque el producto quiere decir "seguridad para servidores MCP" y no había con qué
respaldarlo: `results/mcp/` mide *nuestro* servidor MCP, que es lo contrario. Estos tests cuidan
las propiedades de las que depende esa medición, incluidas dos que este corpus agrega y los
anteriores no tenían: que sea multi-CWE sin salirse de la taxonomía del motor, y que la regla de
publicación del lock coincida con los pares que realmente hay.

Los ids del holdout NO se escriben en este archivo: se leen del lock. Un test que nombre los
casos que protege los quema igual que cualquier otro archivo.
"""

import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

RAIZ = Path(__file__).resolve().parents[1]
CORPUS = RAIZ / "corpus" / "mcp_servers"
HERRAMIENTAS = RAIZ / "corpus_tools" / "mcp_servers"


def _modulo(nombre: str):
    """Importa un archivo de `corpus_tools/mcp_servers/` por ruta explícita.

    No se usa `sys.path`: `corpus_tools/ruta2/` y `corpus_tools/path_traversal/` tienen sus
    propios `etiquetas.py`, `seleccionar.py` y `congelar.py`, y con varios directorios en el
    path gana el que esté primero. El corpus de ruta2 ya había chocado con esto.
    """
    spec = importlib.util.spec_from_file_location(f"mcp_servers_{nombre}",
                                                  HERRAMIENTAS / f"{nombre}.py")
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
    ahora, _ = _modulo("congelar").digest()
    for campo in ("labels_sha256", "manifest_pairs_sha256", "cases_sha256", "ids"):
        assert lock[campo] == ahora[campo], f"cambió {campo} del holdout congelado"


def test_la_corrida_del_holdout_quedo_registrada(lock):
    """El holdout se gastó el 2026-12-05, junto con el de A2 (D-080). Hasta entonces este test
    exigía `corrido: null`. Ahora exige lo contrario: que el lock diga **qué motor** se midió,
    escrito antes de medir, que es la única garantía de que el número es de ese motor.

    Cualquier número nuevo sobre este conjunto ya no mide fuera de muestra.
    """
    corrido = lock["corrido"]
    assert corrido, "el lock perdió el registro de la corrida"
    for campo in ("fecha", "criterio", "commit_del_motor", "reglas", "semgrep", "modelo", "salida"):
        assert corrido.get(campo), f"el registro de la corrida no dice {campo}"
    assert corrido["commit_del_motor"] == "4e9834d" and corrido["reglas"] == "semgrep-3a2fa98abc53"
    assert (RAIZ / corrido["salida"] / "resumen.json").is_file()


def test_el_corredor_de_los_holdouts_se_niega_a_repetir(monkeypatch):
    monkeypatch.syspath_prepend(str(RAIZ / "corpus_tools" / "holdout_pilar1"))
    monkeypatch.delitem(sys.modules, "correr", raising=False)
    from correr import main

    with pytest.raises(SystemExit, match="ya se corrió"):
        main(["--i-know-this-is-final"])


def test_el_lock_dice_para_que_sirve_y_con_que_criterio(lock):
    """El criterio se escribe nombrando la cantidad exacta, no parafraseando de memoria."""
    para = lock["para_que"]
    assert "pair_correct_strict" in para["cantidad"]
    assert "por clase" in para["cantidad"].lower()
    assert para["se_publica"] and para["no_se_hace"] and para["es"]
    assert lock["motor_previo"]["commit"] != "desconocido"


def test_la_regla_de_publicacion_coincide_con_los_pares_que_hay(lock, pares):
    """La regla se escribió antes de medir: con menos de 3 pares en una clase, no se publica
    precisión ni recall porque los únicos valores posibles son 0, 50 y 100 %.

    Este test existe para que la regla no quede como una frase decorativa: si mañana alguien
    agrega pares a una clase, la lista de clases que publican número tiene que moverse con
    ellos, y si no se mueve el lock está mintiendo.
    """
    regla = lock["para_que"]["regla_de_publicacion"]
    minimo = regla["minimo_pares_por_clase"]
    hold = Counter(p["clase"] for p in pares if p["particion"] == "holdout")

    esperado_publican = sorted(c for c, n in hold.items() if n >= minimo)
    esperado_conteo = {c: n for c, n in sorted(hold.items()) if n < minimo}
    assert sorted(regla["publican_numero"]) == esperado_publican
    assert regla["solo_conteo"] == esperado_conteo
    assert lock["pares_por_clase"] == dict(sorted(hold.items()))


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

def test_todos_los_elegidos_estan_etiquetados_o_descartados(pares):
    """Nada se cae en silencio: los 37 elegidos están en el manifiesto o en los descartes."""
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
        assert vuln.ground_truth and not fixed.ground_truth


def test_la_linea_del_sumidero_no_esta_vacia_ni_es_un_comentario(pares):
    """Un sumidero en una línea en blanco o en un comentario no es un sumidero: es un número de
    línea que quedó viejo. `build_corpus.py` ya rechaza la línea vacía; acá se agrega el
    comentario, que es la forma en la que un corrimiento de líneas pasa desapercibido."""
    for p in pares:
        archivo = (CORPUS / "cases" / p["particion"] / f"{p['id'].lower()}-vuln" / "code"
                   / p["sink"]["archivo"])
        linea = archivo.read_text(encoding="utf-8").splitlines()[p["sink"]["linea"] - 1].strip()
        assert linea, f"{p['id']}: la línea del sumidero está vacía"
        assert not linea.startswith("#"), f"{p['id']}: el sumidero cae en un comentario: {linea!r}"


def test_las_clases_son_las_mismas_que_usan_los_corpus_anteriores(pares):
    """Este corpus es multi-CWE, al contrario de ruta2. La libertad de elegir clase no incluye
    inventar una: una clase que los corpus anteriores no usan no se puede comparar con nada.

    **Ojo con cuál taxonomía.** En el proyecto hay DOS diccionarios llamados `CLASSES`:

      * `llm_audit/schema.py` — estilo OWASP-LLM (`prompt_injection`,
        `insecure_output_handling`, `excessive_agency`, `sensitive_data_leakage`,
        `insecure_model_loading`, `classic_llm_tooling`). Es la que usan los prompts del modelo.
      * `corpus_tools/real_llm/fetch_advisories.py` — CWE -> clase de corpus
        (`path_traversal`, `code_injection`, `ssrf`, `secrets_leak`, `xss`, `deserialization`,
        `excessive_agency`). Es la que usan `manifest.yaml` y el scoring.

    Las dos comparten el nombre y sólo una clase (`excessive_agency`), así que son fáciles de
    confundir: este test apuntaba a la equivocada y pasó a estar bien recién cuando se nombró la
    de corpus. La diferencia queda escrita acá para que el próximo no la descubra de nuevo.
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "fa_taxonomia", RAIZ / "corpus_tools" / "real_llm" / "fetch_advisories.py")
    fa = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fa)

    clases = {p["clase"] for p in pares}
    assert clases <= set(fa.CLASSES), f"clases fuera de la taxonomía: {clases - set(fa.CLASSES)}"


def test_es_todo_python(pares):
    """El alcance declarado es Python, igual que en ruta2. Un corpus que se agrande solo
    mediría flojo otra cosa sin que nadie lo decida."""
    assert all(any(f.endswith(".py") for f in p["archivos"]) for p in pares)


def test_las_dos_particiones_son_posteriores_al_corte(pares):
    """MCP se anunció en noviembre de 2024 y el corte del proyecto es 2024-09-19, así que no
    puede haber efecto de memoria del modelo del triaje en ninguna de las dos particiones. Si
    algún día entra un caso anterior al corte, este test lo hace visible en vez de dejar que se
    cuele."""
    anteriores = [p["id"] for p in pares if p["pre_corte"]]
    assert not anteriores, f"hay pares anteriores al corte: {anteriores}"


def test_la_seleccion_se_reproduce_desde_los_candidatos():
    """La selección es determinista y no mira nada del motor. Si `elegidos.json` no se puede
    reproducir corriendo la misma función sobre `candidatos.json`, alguien lo editó a mano y el
    corpus deja de ser auditable."""
    seleccionar = _modulo("seleccionar")

    advs = json.loads((HERRAMIENTAS / "candidatos.json").read_text())
    advs = list(advs.values()) if isinstance(advs, dict) else advs
    recalculado, _ = seleccionar.seleccionar(advs, seleccionar.CUPO)
    guardados = json.loads((HERRAMIENTAS / "elegidos.json").read_text())
    assert [a["id"] for a in recalculado] == [a["id"] for a in guardados]
    assert [a["particion"] for a in recalculado] == [a["particion"] for a in guardados]


def test_ningun_repositorio_aporta_mas_de_dos_pares(pares):
    """Sin tope por repo, medir "seguridad para servidores MCP" sería medir praisonai y
    mcp-atlassian, que entre los dos ponían el 38 % de los advisories del paso 1."""
    repetidos = {r: n for r, n in Counter(p["repo"].lower() for p in pares).items() if n > 2}
    assert not repetidos, f"repos con más de 2 pares: {repetidos}"


def test_ningun_par_esta_en_un_repositorio_ya_usado(pares):
    """La exclusión por REPOSITORIO, que es la unidad que usan los tres corpus anteriores.

    Este test existe porque el bug ya pasó. `clasificar.py` cargaba los 154 repos usados por
    `path_traversal`, `symlink`, `real_llm` y `ruta2`, los **imprimía** en su resumen
    ("1081 ids y 154 repos") y después filtraba sólo por id de advisory. Cuatro pares quedaron en
    repos ya usados, y **dos de ellos venían del holdout de `path_traversal`**, que sigue sin
    gastarse: el corpus nuevo tenía adentro código de un conjunto congelado que nadie miró.

    Un repo de los dos lados haría que medir acá dependa de código que ya se usó para ajustar el
    motor. Que el resumen dijera que la exclusión se aplicaba es lo que lo hizo invisible, así
    que de acá en adelante lo comprueba un test y no un `print`.
    """
    repos_usados: dict[str, list[str]] = {}
    for rel in ("corpus/path_traversal/manifest.yaml", "corpus/symlink/manifest.yaml",
                "corpus/real_llm/manifest.yaml", "corpus/ruta2/manifest.yaml"):
        p = RAIZ / rel
        if not p.exists():
            continue
        for par in (yaml.safe_load(p.read_text(encoding="utf-8")).get("pares") or []):
            if par.get("repo"):
                repos_usados.setdefault(par["repo"].lower(), []).append(
                    f"{rel.split('/')[1]}·{par['id']}({par.get('particion', '?')})")

    choques = [(p["id"], p["repo"], repos_usados[p["repo"].lower()])
               for p in pares if p["repo"].lower() in repos_usados]
    assert not choques, "pares en repositorios ya usados por otro corpus: " + "; ".join(
        f"{i} ({r} ya en {', '.join(u)})" for i, r, u in choques)


def test_si_el_holdout_se_rehizo_queda_dicho_por_que(lock):
    """Rehacer un congelado es legítimo sólo si no se midió nada y el motivo está escrito.

    Si alguna vez se rehace después de correrlo, sería descartar una medición y volver a tirar
    los dados, que es justo lo que un holdout existe para impedir. `congelar.py --rehacer` se
    niega en ese caso; esto comprueba que el registro quedó.
    """
    if "rehecho" not in lock:
        return
    r = lock["rehecho"]
    assert len(r["motivo"].split()) >= 5, "el motivo tiene que ser una explicación"
    assert r["nunca_se_habia_corrido"] is True
    assert "ids_que_se_fueron" in r and "ids_que_se_sumaron" in r
    assert not r["ids_que_se_sumaron"], (
        "un rehecho que AGREGA ids al holdout no es una corrección: es elegir el examen")


# --- la etiqueta doble declarada (D-057) ----------------------------------------------------

def test_la_etiqueta_doble_no_toca_la_etiqueta_que_mide(pares):
    """`cwe_diagnosticado` declara el diagnóstico SIN mover el ground truth.

    Es el patrón de D-052: la fuente queda intacta y el diagnóstico se agrega al lado. Dos casos
    de `dev` que el advisory llama `CWE-78` son en realidad inyección de argumentos, y eso se
    dice sin reescribir `cwe` ni `cwes_advisory`, porque reescribirlos movería un número
    publicado —el denominador de CWE-78— después de haberlo medido.

    Este test es el que impide que la declaración se convierta, con el tiempo, en un
    reetiquetado silencioso.
    """
    con_doble = [p for p in pares if p.get("cwe_diagnosticado")]
    assert con_doble, "no hay ninguna etiqueta doble declarada y D-057 dice que hay dos"
    for p in con_doble:
        assert p["cwe"] != p["cwe_diagnosticado"], (
            f"{p['id']}: si el diagnóstico coincide con la etiqueta, el campo no declara nada")
        assert p["cwe"] in p["cwes_advisory"], (
            f"{p['id']}: la etiqueta que mide dejó de ser la del advisory, y eso es un "
            f"reetiquetado, no una declaración")


def test_el_diagnostico_declarado_comparte_familia_con_la_etiqueta(pares):
    """Si el diagnóstico cayera en otra familia, la declaración cambiaría qué coincide.

    La etiqueta doble sólo es gratis mientras las dos clases coincidan por familia: así el caso
    se acredita igual que antes y el campo es puramente informativo. Un diagnóstico de otra
    familia sería una decisión de medición disfrazada de nota al pie.
    """
    from scoring.cwe import same_family

    for p in (x for x in pares if x.get("cwe_diagnosticado")):
        assert same_family(p["cwe"], p["cwe_diagnosticado"]), (
            f"{p['id']}: {p['cwe']} y {p['cwe_diagnosticado']} no comparten familia, así que la "
            f"etiqueta doble no es gratis")


def test_el_ground_truth_de_los_casos_no_se_toco(pares):
    """La declaración vive en el manifiesto; los `ground_truth.yaml` quedan como estaban.

    Son los que el scoring lee para comparar. Si la declaración se filtrara ahí, movería los
    números sin que nadie lo hubiera decidido.
    """
    for p in (x for x in pares if x.get("cwe_diagnosticado")):
        base = CORPUS / "cases" / p["particion"]
        vuln = base / f"{p['id'].lower()}-vuln" / "ground_truth.yaml"
        fixed = base / f"{p['id'].lower()}-fixed" / "ground_truth.yaml"
        if vuln.exists():
            texto = vuln.read_text(encoding="utf-8")
            assert "cwe_diagnosticado" not in texto, f"{vuln}: la declaración se filtró al scoring"
            assert p["cwe"] in texto, f"{vuln}: ya no dice {p['cwe']}"
        if fixed.exists():
            # La mitad parcheada no espera hallazgos: su ground truth es una lista vacía, y eso
            # es lo que la hace servir de mitad parcheada.
            assert yaml.safe_load(fixed.read_text(encoding="utf-8")) in ([], None), (
                f"{fixed}: la mitad parcheada dejó de esperar cero hallazgos")
