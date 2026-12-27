"""El pase de seguimiento del dato entre funciones para CWE-22.

Lo que estos tests fijan, en orden de importancia:

1. **Qué suprime y qué no.** El pase suprime SOLO con evidencia positiva de los dos lados: hay
   flujo desde una entrada externa Y una barrera lo corta. No suprime por ausencia de flujo, y
   nunca suprime con el rastreo incompleto. Esa última es la condición 3 del criterio de
   `corpus/ruta2/criterio.md`, y es sobre el mecanismo, no sobre el resultado.
2. **Que apagado no cambia nada.** El pase nace apagado; con `pase_profundo=False` la salida
   tiene que ser idéntica a la de siempre.
3. **Que sin CodeQL se declara en vez de callarse.** Este tier corre con tree-sitter por default
   (D-002); ahí el pase no puede rastrear y tiene que decirlo.
"""

import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

import rastreo.models
from rastreo.models import Rastreo

RAIZ = Path(__file__).resolve().parents[1]


# --- la política de supresión -----------------------------------------------------------

@pytest.mark.parametrize("veredicto,completo,suprime", [
    ("validado", True, True),        # el único caso que suprime
    ("validado", False, False),      # rastreo incompleto: no suprime aunque diga validado
    ("sin_flujo", True, False),      # "no encontré" no es "no hay"
    ("sin_flujo", False, False),
    ("sin_sumidero", True, False),   # acá no se rastreó nada: nunca suprime, ni con completo=True
    ("sin_sumidero", False, False),
    ("sin_validar", True, False),    # llega sin validar: se muestra, que es el punto
    ("origen_benigno", True, False),   # medido, no pasó el criterio, apagado
    ("origen_benigno", False, False),
    ("no_se_pudo", False, False),
])
def test_solo_suprime_con_evidencia_positiva_y_rastreo_completo(veredicto, completo, suprime):
    assert Rastreo(veredicto=veredicto, completo=completo).suprime is suprime


def test_origen_benigno_esta_apagado_y_el_numero_que_lo_apago_esta_escrito():
    """No pasó el criterio y queda apagado, con los números en el código y no sólo en un informe.

    Condición 1: 3 supresiones en mitades vulnerables, y la condición pedía cero. Condición 2:
    `pair_correct_strict` 4 y 4. El test mira la constante y el comentario porque lo que no hay
    que perder es el motivo: si alguien la prende, tiene los números a la vista.
    """
    assert rastreo.models.ORIGEN_BENIGNO_SUPRIME is False
    fuente = Path(rastreo.models.__file__).read_text(encoding="utf-8")
    assert "condición 1" in fuente and "condición 2" in fuente
    assert "NO CUMPLE" in fuente


def test_prender_origen_benigno_es_una_sola_constante(monkeypatch):
    """Apagado no es borrado: la condición sigue implementada y se prende en un lugar.

    Importa que sea un solo punto, porque prenderlo pide una medición nueva y el próximo que la
    haga no tiene que volver a escribir la query.
    """
    r = Rastreo(veredicto="origen_benigno", completo=True)
    assert r.suprime is False
    monkeypatch.setattr(rastreo.models, "ORIGEN_BENIGNO_SUPRIME", True)
    assert r.suprime is True
    assert Rastreo(veredicto="origen_benigno", completo=False).suprime is False


def test_no_suprimir_por_ausencia_esta_escrito_y_tiene_su_motivo():
    """Suprimir los 49 `spurious` de CWE-22 sería el premio más grande del pase y no se hace.

    El motivo no es prudencia abstracta: al escribir los casos sintéticos, un sumidero protegido
    con `secure_filename` no devolvió "llega pero validado" sino NINGUNA fila, porque el
    rastreador no propaga taint por esa función. O sea que "no hay filas" y "no llega nada de
    afuera" son indistinguibles desde afuera, y suprimir por ausencia escondería cualquier
    vulnerabilidad que pase por una función sin modelo.
    """
    doc = Rastreo.suprime.__doc__ or ""
    assert "secure_filename" in doc and "CAP_CONTRADICTED" in doc


# --- la query, sobre casos escritos desde la definición de CWE-22 -----------------------

CASOS = textwrap.dedent('''
    import os
    import re
    import flask
    from werkzeug.utils import secure_filename

    app = flask.Flask(__name__)
    BASE = "/var/data"

    @app.route("/a")
    def sin_barrera():
        return abrir(flask.request.args["n"])

    def abrir(nombre):
        return open(os.path.join(BASE, nombre)).read()

    @app.route("/b")
    def con_basename():
        nombre = os.path.basename(flask.request.args["n"])
        return open(os.path.join(BASE, nombre)).read()

    def sin_entrada_externa():
        return open(os.path.join(BASE, "config.yaml")).read()

    NOMBRE = "config.yaml"

    def dos_constantes():
        return open(os.path.join(BASE, NOMBRE)).read()

    def con_parametro(filename):
        return open(os.path.join(BASE, filename)).read()

    def compone_y_usa_lejos(nombre):
        destino = os.path.join(BASE, nombre)
        if not destino:
            return ""
        if not os.path.isfile(destino):
            return ""
        return open(destino).read()

    def con_config(cfg):
        return open(os.path.join(BASE, cfg.get("ruta"))).read()

    @app.route("/c")
    def solo_normpath():
        nombre = flask.request.args["n"]
        return open(os.path.normpath(os.path.join(BASE, nombre))).read()

    @app.route("/d")
    def tres_saltos():
        return n1(flask.request.args["n"])

    def n1(x):
        return n2(x)

    def n2(x):
        return open(os.path.join(BASE, x)).read()

    @app.route("/e")
    def con_contencion():
        p = os.path.realpath(os.path.join(BASE, flask.request.args["n"]))
        if not p.startswith(BASE + os.sep):
            return "no", 400
        return open(p).read()

    @app.route("/f")
    def con_lista_blanca():
        n = flask.request.args["n"]
        if not re.match(r"^[A-Za-z0-9_.-]+$", n):
            return "no", 400
        return open(os.path.join(BASE, n)).read()

    @app.route("/g")
    def guarda_tras_el_merge():
        n = ""
        if "n" in flask.request.args:
            n = flask.request.args["n"]
            if not re.match(r"^[A-Za-z0-9_.-]+$", n):
                return "no", 400
        return open(os.path.join(BASE, n)).read()
''')


def _correr_query(tmp_path_factory, codigo: str, nombre: str, **modos):
    """Corre la query de verdad sobre una base de CodeQL de verdad, con los modos que se pidan.

    Usa `packs_de` —el mismo que usa el pase— y no una lista escrita acá: si los packs que el
    pase pasa dejan de ser los correctos, estos tests se enteran.
    """
    from rastreo.cwe22 import MODELOS_DIR, packs_de

    if not shutil.which("codeql"):
        pytest.skip("no hay codeql en esta máquina")
    repo = tmp_path_factory.mktemp(nombre)
    destino = repo / modos.pop("archivo", "app.py")
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(codigo)
    db = repo / "db"
    r = subprocess.run(["codeql", "database", "create", str(db), "--language=python",
                        f"--source-root={repo}", "--overwrite"], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"no se pudo crear la base: {r.stderr[-200:]}")
    bqrs = repo / "out.bqrs"
    r = subprocess.run(["codeql", "query", "run", f"--database={db}", f"--output={bqrs}",
                        f"--additional-packs={MODELOS_DIR}",
                        *packs_de(modos.get("modo_mcp", False)),
                        str(RAIZ / "rastreo" / "ql" / "python" / "ruta_externa.ql")],
                       capture_output=True, text=True)
    assert r.returncode == 0, f"la query no corrió: {r.stderr[-400:]}"
    d = subprocess.run(["codeql", "bqrs", "decode", "--format=json", "--result-set=#select",
                        str(bqrs)], capture_output=True, text=True)
    import json
    return json.loads(d.stdout)["tuples"]


@pytest.fixture(scope="module")
def filas(tmp_path_factory):
    """Los casos de siempre, con los dos modos APAGADOS: tiene que dar lo de siempre."""
    return _correr_query(tmp_path_factory, CASOS, "rastreo_sintetico")


def _preguntas(filas, linea_contiene: str) -> set[str]:
    """Las preguntas que la query contestó para el sumidero de la línea que contiene ese texto."""
    lineas = CASOS.splitlines()
    objetivo = next(i for i, l in enumerate(lineas, 1) if linea_contiene in l)
    # la línea del archivo escrito arranca en 1 y el textwrap deja una línea vacía al principio
    return {f[2] for f in filas if abs(int(f[1]) - objetivo) <= 1}


def test_un_flujo_sin_barrera_se_ve_entero(filas):
    assert _preguntas(filas, "return open(os.path.join(BASE, nombre)).read()") >= {"alcanza", "sin_barrera"}


def test_basename_corta_el_flujo_y_eso_es_lo_que_suprime(filas):
    """`alcanza` sin `sin_barrera` es la evidencia positiva de los dos lados."""
    p = _preguntas(filas, "nombre = os.path.basename")
    assert "alcanza" in p or not p, "si hay flujo, tiene que verse el alcance"
    assert "sin_barrera" not in p, "basename reduce a nombre: tiene que cortar"


def test_normpath_solo_no_es_barrera(filas):
    """Colapsa `..` léxicamente, no sigue enlaces y no comprueba nada. Es la definición que usa
    `agent/specialists/path_traversal_narrow.yaml` y tiene que valer igual acá."""
    assert _preguntas(filas, "os.path.normpath") >= {"alcanza", "sin_barrera"}


def test_el_rastreo_cruza_tres_funciones(filas):
    """Si esto falla, el pase no es interprocedural y no sirve para lo que se escribió."""
    assert _preguntas(filas, "return open(os.path.join(BASE, x)).read()") >= {"alcanza", "sin_barrera"}


def test_una_ruta_hecha_de_constantes_da_origen_benigno(filas):
    """La condición positiva: todos los orígenes escritos ahí y todos benignos.

    Antes este caso no producía NINGUNA fila, y eso era el problema: "no hay filas" no se podía
    distinguir de "el rastreador perdió el flujo", así que no se podía suprimir. Ahora produce una
    afirmación positiva, que sí se puede.
    """
    p = _preguntas(filas, 'return open(os.path.join(BASE, "config.yaml")).read()')
    assert "origen_benigno" in p
    assert "alcanza" not in p


def test_dos_constantes_de_modulo_tambien(filas):
    assert "origen_benigno" in _preguntas(filas, "os.path.join(BASE, NOMBRE)")


def test_un_parametro_NO_es_origen_benigno(filas):
    """Lo que la función no puede clasificar bloquea la supresión, y un parámetro es el caso
    más común: su valor lo decide quien llama, que puede estar en otro archivo."""
    assert "origen_benigno" not in _preguntas(filas, "os.path.join(BASE, filename)")


def test_la_configuracion_NO_es_origen_benigno(filas):
    """`cfg.get("ruta")` es el resultado de una llamada, no un literal. Queda afuera aunque sea
    una de las categorías de falsos positivos más grandes del corpus (`classic-py-config-to-path`
    pone 12 sobre dev): ensanchar la definición es una decisión aparte, con su medición."""
    assert "origen_benigno" not in _preguntas(filas, 'cfg.get("ruta")')


# --- "no hay sumidero acá" no es "no le llega nada" ---------------------------------------

def test_toda_fila_de_flujo_tiene_su_fila_de_sumidero(filas):
    """La invariante que hace que la ausencia del mapa signifique una sola cosa.

    Las filas `sumidero` tienen que ser un superconjunto de todas las demás: si una línea
    contestó alguna pregunta, es porque ahí hay un sumidero. Si esto se rompe, el reparto de
    `aplicar` reparte mal.
    """
    con_pregunta = {(f[0], int(f[1])) for f in filas
                    if f[2] in ("alcanza", "sin_barrera", "origen_benigno")}
    sumideros = {(f[0], int(f[1])) for f in filas if f[2] == "sumidero"}
    assert con_pregunta <= sumideros
    assert sumideros, "sin filas de sumidero el pase no puede distinguir ausencias"


def test_una_linea_de_join_sin_open_cerca_no_tiene_ninguna_fila(filas):
    """El caso que motivó el arreglo, sobre una base de CodeQL de verdad.

    `os.path.join` **no** es un `FileSystemAccess.getAPathArgument()`: el sumidero es el `open()`.
    Las reglas del proyecto marcan la línea del `join` (`py-path-join-sin-contencion`), así que
    cuando el `open()` queda a más de `TOLERANCIA` líneas, la línea marcada no tiene NINGUNA
    fila — ni `sumidero`. Antes eso salía `sin_flujo` con `completo=True`, afirmando que la query
    había mirado una línea que nunca miró.
    """
    assert _preguntas(filas, "destino = os.path.join(BASE, nombre)") == set(), (
        "si esta línea empieza a tener filas, `os.path.join` pasó a ser sumidero y hay que "
        "revisar el reparto de `aplicar`")
    assert "sumidero" in _preguntas(filas, "return open(destino).read()")


def test_el_mapa_trae_un_sumidero_por_cada_sumidero(monkeypatch):
    """`rastrear_repo` convierte la fila `sumidero` sin flujo en un `sin_flujo` explícito."""
    from codeindex.codeql_backend import CodeQLIndex

    import rastreo.cwe22 as cwe22

    class IndiceFalso(CodeQLIndex):
        def __init__(self):  # no llama a super: esto no necesita CodeQL
            self.languages = ["python"]

    #        archivo,  línea, pregunta,     clase,    src_archivo, src_linea
    filas = [("a.py", 10, "sumidero", "", "", 0),
             ("a.py", 10, "alcanza", "remote", "a.py", 3),
             ("a.py", 10, "sin_barrera", "remote", "a.py", 3),
             ("a.py", 20, "sumidero", "", "", 0),
             ("a.py", 30, "sumidero", "", "", 0),
             ("a.py", 30, "alcanza", "remote", "a.py", 3)]
    monkeypatch.setattr(cwe22, "_filas", lambda index, lang, timeout, **kw: (filas, ""))

    mapa, fallaron, _, topes = cwe22.rastrear_repo(IndiceFalso())
    assert topes == [], "sin modo MCP no hay tope que declarar"
    assert not fallaron
    assert mapa[("a.py", 10)].veredicto == "sin_validar"
    assert mapa[("a.py", 30)].veredicto == "validado"
    # el sumidero que no contestó ninguna otra pregunta: está en el mapa, y dice por qué
    assert mapa[("a.py", 20)].veredicto == "sin_flujo"
    assert mapa[("a.py", 20)].completo is True
    assert "hay un sumidero de ruta en esta línea" in mapa[("a.py", 20)].motivo
    # y una línea sin sumidero no está en el mapa, que es lo que `aplicar` necesita
    assert ("a.py", 99) not in mapa


# --- el cableado en el tier ---------------------------------------------------------------

def _diff_y_repo(tmp_path):
    from agent.whole import synthetic_diff

    # `filename` está en la lista de nombres de parámetro de las reglas y dispara
    # py-path-join-sin-contencion, que es una de las dos que ponen el 82 % del ruido de CWE-22.
    (tmp_path / "a.py").write_text(
        'import os\n\nBASE = "/var/data"\n\n\ndef leer(filename):\n'
        "    return open(os.path.join(BASE, filename)).read()\n")
    return synthetic_diff(tmp_path, ["a.py"]), tmp_path


def test_apagado_por_default_y_no_toca_la_salida(tmp_path):
    """El pase nace apagado (criterio: hasta pasar el holdout de corpus/ruta2)."""
    from mcp_server.engine import RulesConfig, run_rules_tier

    assert RulesConfig().pase_profundo is False
    diff, repo = _diff_y_repo(tmp_path)
    a = run_rules_tier(repo, diff, RulesConfig(fast=True, verify_fixes=False))
    b = run_rules_tier(repo, diff, RulesConfig(fast=True, verify_fixes=False, pase_profundo=False))
    assert [f.id for f in a.findings] == [f.id for f in b.findings]
    assert all(f.rastreo_completo is None for f in a.findings), (
        "con el pase apagado nadie puede declarar un rastreo que no se hizo")


def test_sin_codeql_se_declara_y_no_suprime_nada(tmp_path, monkeypatch):
    """Este tier corre con tree-sitter por default (D-002). Si el pase no puede rastrear, lo dice.

    Es el agujero de D-035 otra vez: un hallazgo que no se pudo rastrear no puede salir igual que
    uno que se rastreó y quedó limpio.
    """
    import codeindex

    from mcp_server.engine import RulesConfig, run_rules_tier

    def sin_codeql(*a, **kw):
        raise RuntimeError("no hay codeql en esta máquina")

    monkeypatch.setattr(codeindex, "open_index", sin_codeql)
    diff, repo = _diff_y_repo(tmp_path)
    out = run_rules_tier(repo, diff, RulesConfig(fast=True, verify_fixes=False, pase_profundo=True))

    from scoring.cwe import same_family
    rutas = [f for f in out.findings if same_family(f.cwe, "CWE-22")]
    assert rutas, "el caso de prueba tiene que producir al menos un hallazgo de ruta"
    assert all(f.rastreo_completo is False for f in rutas)
    assert not out.discarded, "sin rastreo no se suprime nada"
    assert any("no pudo abrir el índice" in n for n in out.notes)


# --- las guardas, y el límite que tienen -------------------------------------------------

def test_la_contencion_tras_resolver_corta_el_flujo(filas):
    """`realpath` y después `startswith(base + os.sep)`: la neutralización que pide CWE-22.

    Va como guarda y no como nodo del camino, y eso es la corrección de D-048. La primera versión
    marcaba el objeto del `.startswith(...)` como nodo limpio y, medida sobre dos repos enteros,
    tenía 41 y 28 nodos de barrera que no cortaban un solo flujo: una comprobación es control de
    flujo, no un punto por el que el dato pasa.
    """
    p = _preguntas(filas, "if not p.startswith")
    assert "sin_barrera" not in _preguntas(filas, "return open(p).read()")


def test_la_lista_blanca_por_regex_corta_el_flujo(filas):
    """Es la forma del arreglo de upstream en `ghsa-hh2q-qv66-jcqg`, y el modelo no la tenía."""
    assert "sin_barrera" not in _preguntas(filas, 'return open(os.path.join(BASE, n)).read()')


def test_la_guarda_sobrevive_al_merge_de_control_de_flujo(filas):
    """La forma más común que hay: validar dentro de un `if` y usar después.

        name = ''
        if 'name' in request.args:
            name = os.path.normpath(request.args.get('name'))
            if not re.match(...):
                return 400
        config_pkl = os.path.join(CONFIG_PATH, name)   # acá la definición es un nodo phi

    Esto NO funcionaba y quedó como límite escrito en D-048. Lo que faltaba era entender el
    mecanismo: ESSA crea una **refinación de borde** por rama, así que la guarda lee una versión
    de la variable y al phi entra otra. Buscar la que el test lee nunca iba a encontrarla.

    Dos cosas que se probaron y NO son el camino, anotadas para no repetirlas:
      - `BarrierGuard::getABarrierNode()` exige la misma definición en el nodo guardado y en el
        uso, y tras el merge la definición es un phi.
      - exigir que la guarda **domine** el uso: el bloque sucesor tiene dos predecesores (se
        llega por la rama buena y por el `if` externo que no entró), así que ninguna guarda lo
        domina. Es correcto que no lo domine; forzarlo era inventar una garantía.

    Lo que sí: el phi está limpio si **todas** sus entradas lo están, cada una por una guarda o
    por asignar un literal. Verificado además sobre un repo entero (whoogle-search en los dos
    commits): el pase da 0 validados en la mitad vulnerable y 3 en la parcheada, y esos 3 son los
    sumideros que el arreglo de upstream protege.
    """
    lineas = [i for i, l in enumerate(CASOS.splitlines(), 1)
              if "return open(os.path.join(BASE, n)).read()" in l]
    assert len(lineas) == 2, "el fixture tiene que tener el caso con merge y el caso sin merge"
    con_merge = {f[2] for f in filas if abs(int(f[1]) - lineas[-1]) <= 1}
    assert "sin_barrera" not in con_merge, (
        "la guarda tiene que sobrevivir al merge; si volvió a romperse, mirá las refinaciones "
        "de borde en rastreo/ql/python/ruta_externa.ql")
    assert "alcanza" in con_merge, "el flujo tiene que seguir viéndose: lo que cambia es la barrera"


# --- los modos librería y MCP, apagados por default --------------------------------------

CASOS_MODOS = textwrap.dedent('''
    import os
    from fastmcp import FastMCP

    mcp = FastMCP("demo")
    BASE = "/var/data"


    @mcp.tool()
    def tool_con_llamada(nombre: str) -> str:
        return open(os.path.join(BASE, nombre)).read()


    @mcp.tool
    def tool_sin_llamada(nombre: str) -> str:
        return open(os.path.join(BASE, nombre)).read()


    def api_publica(ruta: str) -> str:
        return open(os.path.join(BASE, ruta)).read()


    def _privada(ruta: str) -> str:
        return open(os.path.join(BASE, ruta)).read()


    @mcp.tool()
    def demasiados(a, b, c, d, e, f, g, h, i, j, k, ruta):
        destino = os.path.join(BASE, ruta)
        return open(destino).read()
''')


def _clases(filas, linea_contiene: str) -> set[str]:
    """Las clases de entrada que la query vio para el sumidero de esa línea."""
    lineas = CASOS_MODOS.splitlines()
    objetivo = next(i for i, l in enumerate(lineas, 1) if linea_contiene in l)
    return {f[3] for f in filas if abs(int(f[1]) - objetivo) <= 1 and f[2] == "alcanza"}


@pytest.fixture(scope="module")
def modos_apagados(tmp_path_factory):
    return _correr_query(tmp_path_factory, CASOS_MODOS, "modos_off")


@pytest.fixture(scope="module")
def modo_mcp(tmp_path_factory):
    return _correr_query(tmp_path_factory, CASOS_MODOS, "modo_mcp", modo_mcp=True)


def test_los_dos_modos_nacen_apagados():
    """Prender un modo es pasar un pack. Sin pedir nada, sólo va el base."""
    from rastreo.cwe22 import PACK_BASE, PACK_MCP, packs_de

    assert packs_de(False) == [f"--model-packs={PACK_BASE}"]
    assert packs_de(True) == [f"--model-packs={PACK_BASE}", f"--model-packs={PACK_MCP}"]


def test_el_pack_base_no_es_cosmetico():
    """Sin el pack base la query NO corre: falla con 'extensional predicate not defined'.

    Se descubrió rompiendo los tests. Queda fijado porque es la diferencia entre 'la query no
    rastrea nada nuevo' y 'la query no corre', y las dos se parecen desde afuera.
    """
    from rastreo.cwe22 import PACK_BASE, packs_de

    assert any(PACK_BASE in a for a in packs_de(False))
    assert any(PACK_BASE in a for a in packs_de(True))


def test_con_el_modo_apagado_no_hay_ninguna_fuente_nueva(modos_apagados):
    """El silencio: sin el pack de MCP, ni la tool ni la función pública son entrada externa."""
    assert _clases(modos_apagados, "def tool_con_llamada") == set()
    assert _clases(modos_apagados, "def api_publica") == set()
    assert not [f for f in modos_apagados if f[2] == "fuera_del_tope"]


def test_el_modo_mcp_ve_las_dos_formas_del_decorador(modo_mcp):
    """`@mcp.tool` y `@mcp.tool()` se usan las dos, y las dos tienen que dar entrada remota."""
    assert "remote" in _clases(modo_mcp, "return open(os.path.join(BASE, nombre)).read()")
    con = {int(f[1]) for f in modo_mcp if f[2] == "alcanza" and f[3] == "remote"}
    assert len(con) >= 2, "las dos tools tienen que aparecer, no una"


def test_el_modo_mcp_no_toca_la_api_publica(modo_mcp):
    """El modo de MCP no convierte en fuente a una función cualquiera.

    Y de paso sostiene el rechazo del nivel 2 (D-049): la clase `libreria` no existe más, ni
    con el modo prendido ni apagado. Si alguien la vuelve a agregar, este test se entera.
    """
    assert _clases(modo_mcp, "def api_publica") == set()
    assert not [f for f in modo_mcp if f[3] == "libreria"]


def test_un_parametro_fuera_del_tope_se_declara_y_no_se_ignora(modo_mcp):
    """MaD cubre `Parameter[0..9]`. Una tool con más se rastreó a medias y hay que decirlo."""
    fuera = [f for f in modo_mcp if f[2] == "fuera_del_tope"]
    assert len(fuera) == 1, "la tool de 12 parámetros tiene que aparecer una vez"
    archivo, desde, _, cuantos, nombre, hasta = (fuera[0][0], int(fuera[0][1]), None,
                                                 fuera[0][3], fuera[0][4], int(fuera[0][5]))
    assert nombre == "demasiados" and cuantos == "12"
    assert hasta > desde, "el rango tiene que cubrir el cuerpo, no sólo la línea del def"


def test_el_tope_de_la_query_y_el_del_pase_son_el_mismo_numero():
    """Si se mueve uno solo de los dos, el motivo que le decimos al usuario pasa a ser mentira."""
    from rastreo.cwe22 import QL_DIR, TOPE_PARAMETROS_MCP

    ql = (QL_DIR / "python" / "ruta_externa.ql").read_text(encoding="utf-8")
    assert f"result = {TOPE_PARAMETROS_MCP}" in ql
    modelo = (QL_DIR / "modelos" / "mcp" / "modelos" / "mcp.model.yml").read_text(encoding="utf-8")
    assert f"Parameter[0..{TOPE_PARAMETROS_MCP - 1}]" in modelo


def test_dentro_de_una_tool_fuera_del_tope_nada_cierra_ni_suprime():
    """El tope manda sobre el resto del rastreo: ni un `validado` puede suprimir ahí adentro."""
    from rastreo.cwe22 import aplicar

    class F:
        def __init__(self, file, line):
            self.file, self.line, self.cwe, self.motive = file, line, "CWE-22", ""
            self.rastreo_completo = self.rastreo_motivo = None

    mapa = {("app.py", 50): Rastreo(veredicto="validado", completo=True,
                                    motivo="una validación válida corta el flujo")}
    topes = [("app.py", 40, 60, 12, "demasiados")]

    # sin el tope, ese hallazgo se suprimiría
    _, suprimen = aplicar([F("app.py", 50)], mapa, fallaron=set())
    assert len(suprimen) == 1

    # con el tope, no: el rastreo no cerró y se dice por qué
    muestran, suprimen = aplicar([F("app.py", 50)], mapa, fallaron=set(), topes=topes)
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "12 parámetros" in muestran[0].rastreo_motivo
    assert "hasta 10" in muestran[0].rastreo_motivo

    # y un hallazgo fuera del rango no se toca
    _, suprimen = aplicar([F("app.py", 50)], mapa, fallaron=set(),
                          topes=[("app.py", 100, 120, 12, "otra")])
    assert len(suprimen) == 1


# --- preguntarle a CodeQL por la línea donde la ruta se USA ------------------------------

class _F:
    def __init__(self, file, line, cwe="CWE-22"):
        self.file, self.line, self.cwe, self.motive = file, line, cwe, ""
        self.rastreo_completo = self.rastreo_motivo = None


def test_la_linea_de_uso_resuelve_lo_que_la_de_composicion_no():
    """El caso que motiva el cambio, en sus dos mitades.

    La regla marca la línea donde se arma la ruta; CodeQL pone el sumidero donde se usa. Si
    están a más de `TOLERANCIA` líneas, preguntar por la reportada da `sin_sumidero`. Con la
    línea de uso que la atribución ya guardó, se pregunta por donde hay algo que mirar.

    Lo que NO cambia: la línea del hallazgo. Sigue siendo la de composición (D-033, D-037).
    """
    from rastreo.cwe22 import aplicar

    mapa = {("app.py", 40): Rastreo(veredicto="validado", completo=True, entrada="remote",
                                    motivo="llega dato de una entrada externa (remote) pero una "
                                           "validación válida para una ruta corta el flujo")}

    # sin línea de uso: la composición (línea 10) no tiene sumidero y no se inventa nada
    muestran, suprimen = aplicar([_F("app.py", 10)], mapa, fallaron=set())
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "no se rastreó nada" in muestran[0].rastreo_motivo

    # con línea de uso: se pregunta por la 40, y ahí sí hay respuesta
    f = _F("app.py", 10)
    muestran, suprimen = aplicar([f], mapa, fallaron=set(), usos={("app.py", 10): 40})
    assert len(suprimen) == 1 and not muestran
    assert suprimen[0].line == 10, "la línea que ve el usuario no se toca"
    assert "preguntado en la línea 40" in suprimen[0].rastreo_motivo
    assert "corta el flujo" in suprimen[0].rastreo_motivo


def test_la_linea_de_uso_es_segunda_opcion_y_no_pisa_lo_que_ya_se_decidia():
    """Si la línea de composición ya tenía sumidero, el veredicto es el de antes.

    Importa para no mover dos cosas a la vez: lo ya medido no se puede correr por un lado que
    no es el que se está probando.
    """
    from rastreo.cwe22 import aplicar

    mapa = {("app.py", 10): Rastreo(veredicto="sin_flujo", completo=True,
                                    motivo="hay un sumidero de ruta en esta línea y la query no "
                                           "encontró ningún flujo"),
            ("app.py", 40): Rastreo(veredicto="validado", completo=True, motivo="corta el flujo")}
    muestran, suprimen = aplicar([_F("app.py", 10)], mapa, fallaron=set(),
                                 usos={("app.py", 10): 40})
    assert not suprimen, "la composición ya contestaba: la línea de uso no corre"
    assert "preguntado en la línea" not in muestran[0].rastreo_motivo


def test_una_linea_de_uso_que_tampoco_tiene_sumidero_no_inventa_nada():
    from rastreo.cwe22 import aplicar

    muestran, suprimen = aplicar([_F("app.py", 10)], {}, fallaron=set(),
                                 usos={("app.py", 10): 40})
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "no se rastreó nada" in muestran[0].rastreo_motivo


def test_el_motor_descarta_la_linea_de_uso_ambigua():
    """Dos hallazgos en la misma línea reportada con usos distintos: no se elige, se saca.

    Es el mismo principio que todo lo demás del pase: ante una atribución ambigua, la respuesta
    es `completo=False`, no una de las dos.
    """
    from mcp_server.engine import _usos_por_linea
    from triage.models import Origin

    def o(line, uso):
        return Origin(analyzer="semgrep", file="app.py", line=line, cwe="CWE-22",
                      severity="high", confidence=0.5, reasoning="r", linea_de_uso=uso)

    # (10 -> 40) y (10 -> 55) se contradicen: la 10 se saca. La 20 queda.
    assert _usos_por_linea([o(10, 40), o(10, 55), o(20, 30)]) == {("app.py", 20): 30}
    # dos hallazgos que coinciden en el uso no son ambiguos
    assert _usos_por_linea([o(10, 40), o(10, 40)]) == {("app.py", 10): 40}
    # sin línea de uso no hay entrada
    assert _usos_por_linea([o(10, None)]) == {}


# --- la completitud es POR LENGUAJE, no por repo -----------------------------------------

def test_un_lenguaje_sin_query_no_apaga_el_rastreo_de_los_demas():
    """El bug que hacía al pase inerte en cualquier repo políglota, y era silencioso.

    `whoogle-search` tiene archivos JavaScript, así que `index.languages` traía javascript. No
    hay query de rastreo para javascript, y eso se registraba como que el rastreo del repo entero
    había fallado: `completo` quedaba en False para TODO y nada se suprimía nunca, ni los
    hallazgos de Python que sí se habían rastreado bien. Un solo `.js` en el repo alcanzaba para
    apagar el pase sin decir una palabra.

    El arreglo es que un lenguaje fuera del alcance declarado no es un fallo: es un lenguaje que
    el pase no rastrea, y eso se declara por archivo y no por repo.
    """
    from rastreo.cwe22 import LENGUAJE_POR_EXT, aplicar, lenguaje_de

    assert lenguaje_de("app/routes.py") == "python"
    assert lenguaje_de("static/app.js") is None
    assert set(LENGUAJE_POR_EXT.values()) == {"python"}, (
        "si se agrega un lenguaje, hay que agregar su query y revisar este test")

    class F:
        def __init__(self, file, line, cwe="CWE-22"):
            self.file, self.line, self.cwe, self.motive = file, line, cwe, ""
            self.rastreo_completo = self.rastreo_motivo = None

    r = Rastreo(veredicto="validado", completo=True, entrada="remote", motivo="validado")
    mapa = {("app/routes.py", 100): r}

    # python rastreado bien: el hallazgo validado se suprime aunque el repo tenga JS
    muestran, suprimen = aplicar([F("app/routes.py", 100)], mapa, fallaron=set())
    assert len(suprimen) == 1 and not muestran

    # un archivo de un lenguaje que el pase no rastrea: se declara y NO se suprime
    muestran, suprimen = aplicar([F("static/app.js", 7)], {}, fallaron=set())
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "no hay query de rastreo" in muestran[0].rastreo_motivo

    # si la query de python SÍ falló, no se declara ni ausencia de flujo ni ausencia de
    # sumidero: no se miró nada, y eso es `no_se_pudo`
    muestran, suprimen = aplicar([F("otro.py", 3)], {}, fallaron={"python"})
    assert not suprimen and muestran[0].rastreo_completo is False
    assert "no cerró" in muestran[0].rastreo_motivo


# --- el reparto de la ausencia, que es todo el arreglo ------------------------------------

def test_sin_sumidero_y_sin_flujo_dejan_de_ser_la_misma_cosa():
    """Tres ausencias distintas, tres respuestas distintas.

    Era un solo `sin_flujo` con `completo=True` para las tres, y la del medio es la que importa:
    decir "la query corrió entera y no encontró flujo" sobre una línea donde no hay sumidero es
    afirmar completitud sobre algo que nunca se miró. Tercera vez que aparece esta familia de bug
    en el mismo campo (antes: la completitud por repo en vez de por lenguaje, y `cwe_family`
    comparado contra "CWE-22"). El criterio está en `results/rastreo/criterio_sin_sumidero.md`.
    """
    from rastreo.cwe22 import aplicar

    class F:
        def __init__(self, file, line, cwe="CWE-22"):
            self.file, self.line, self.cwe, self.motive = file, line, cwe, ""
            self.rastreo_completo = self.rastreo_motivo = None

    mapa = {("app/a.py", 10): Rastreo(veredicto="sin_flujo", completo=True,
                                      motivo="hay un sumidero de ruta en esta línea y la query "
                                             "no encontró ningún flujo")}

    # (1) hay sumidero y no le llega nada: la query miró, y lo declara completo
    muestran, suprimen = aplicar([F("app/a.py", 10)], mapa, fallaron=set())
    assert not suprimen
    assert muestran[0].rastreo_completo is True

    # (2) no hay sumidero en esa línea: no se miró nada, y NO se declara completo
    muestran, suprimen = aplicar([F("app/a.py", 40)], mapa, fallaron=set())
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "no se rastreó nada" in muestran[0].rastreo_motivo

    # (3) la query de ese lenguaje no cerró: tampoco es ninguna de las dos
    muestran, suprimen = aplicar([F("app/a.py", 40)], mapa, fallaron={"python"})
    assert not suprimen
    assert muestran[0].rastreo_completo is False
    assert "no cerró" in muestran[0].rastreo_motivo

    # y ninguna de las tres puede suprimir, que es lo único que no se negocia
    for fallaron in (set(), {"python"}):
        for linea in (10, 40):
            _, suprimen = aplicar([F("app/a.py", linea)], mapa, fallaron=fallaron)
            assert not suprimen


# --- el servidor MCP guardado en un atributo de instancia --------------------------------

CASO_SELF_MCP = textwrap.dedent('''
    import os
    from fastmcp import FastMCP

    BASE = "/var/data"


    class Servidor:
        def __init__(self):
            self.mcp = FastMCP("demo")
            self._registrar()

        def _registrar(self):
            @self.mcp.tool()
            def leer(nombre: str) -> str:
                return open(os.path.join(BASE, nombre)).read()
''')


def test_modo_mcp_llega_por_un_atributo_de_instancia(tmp_path_factory):
    """`@self.mcp.tool()`, con el `FastMCP` guardado en `self.mcp` y el decorador aplicado
    dentro de otro método, tiene que dar entrada remota igual.

    Es la forma que usa `GHSA-hrcw-xc63-g29m`, el único par de `ruta2/dev` con el sumidero
    etiquetado dentro de una tool. El criterio del paso 3 lo marcó como el riesgo del modelo de
    MaD —si no llegaba había que reportarlo como limitación medida— y llega: el seguimiento de
    tipos de la API graph atraviesa el atributo de instancia. Este test es lo que lo sostiene.
    """
    filas = _correr_query(tmp_path_factory, CASO_SELF_MCP, "self_mcp", modo_mcp=True)
    lineas = CASO_SELF_MCP.splitlines()
    objetivo = next(i for i, l in enumerate(lineas, 1) if "open(os.path.join" in l)
    alcanza = {f[3] for f in filas if int(f[1]) == objetivo and f[2] == "alcanza"}
    assert alcanza == {"remote"}, (
        f"el parámetro de una tool registrada con @self.mcp.tool() tiene que ser entrada remota; "
        f"se vio {alcanza or 'nada'}")

    apagado = _correr_query(tmp_path_factory, CASO_SELF_MCP, "self_mcp_off")
    assert not {f[3] for f in apagado if int(f[1]) == objetivo and f[2] == "alcanza"}, (
        "con el modo apagado no puede haber ninguna entrada: el pack no se pasó")
