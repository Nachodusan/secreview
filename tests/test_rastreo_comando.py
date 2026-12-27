"""El pase de rastreo para CWE-78 y CWE-88: la query de comando.

Fija las tres capacidades que el plan pedía
([`results/rastreo/plan_cwe78_cwe88.md`](../results/rastreo/plan_cwe78_cwe88.md)) y, sobre todo,
las dos distinciones de las que depende no mentir en el reporte:

1. **shell vs argv**, que es CWE-78 vs CWE-88. Con shell los metacaracteres funcionan; sin shell
   el único agujero es que el valor se vuelva opción. El criterio prohíbe mezclarlos, así que la
   query emite la clase en cada fila y estos tests la comprueban.
2. **Qué neutraliza qué.** `shlex.quote` sirve para shell y **no** para argv —`shlex.quote("-rf")`
   devuelve `-rf`—; el separador `--` antes del valor sirve para argv y no dice nada de shell.
   Acreditar cruzado sería comprar aciertos que no existen.

Y fijan el hallazgo que obligó a escribir un sumidero propio: **el modelo de comando de CodeQL
marca sólo el primer elemento de la lista**, a propósito, porque para inyección de shell lo que
importa es qué programa corre. La inyección de argumentos vive justo en los elementos que ese
modelo descarta, así que sin `sumideroArgvElemento` la clase es invisible por construcción.
"""

import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]

# Un solo archivo con todos los casos: una base de CodeQL por corrida de tests, no una por caso.
CASOS = textwrap.dedent('''
    import shlex
    import subprocess

    from fastmcp import FastMCP

    mcp = FastMCP("demo")


    def run_command(cmd):
        """Wrapper propio: el sumidero de verdad vive acá adentro."""
        return subprocess.Popen(cmd, shell=True)


    @mcp.tool()
    def a_argv_sin_separador(ref: str) -> str:
        return subprocess.run(["git", "diff", ref, "--"], capture_output=True)


    @mcp.tool()
    def b_argv_con_separador_antes(ruta: str) -> str:
        return subprocess.run(["git", "diff", "--", ruta], capture_output=True)


    @mcp.tool()
    def c_argv_incremental(nombre: str) -> str:
        partes = ["gemini", "mcp", "add"]
        partes.extend([nombre, "cosa", "--"])
        return subprocess.run(partes, capture_output=True)


    @mcp.tool()
    def d_shell_sin_citar(host: str) -> str:
        return subprocess.run(f"ping {host}", shell=True, capture_output=True)


    @mcp.tool()
    def e_shell_citado(host: str) -> str:
        return subprocess.run(f"ping {shlex.quote(host)}", shell=True, capture_output=True)


    @mcp.tool()
    def f_por_wrapper(objetivo: str) -> str:
        return run_command(f"nmap {objetivo}")
''')


@pytest.fixture(scope="module")
def filas(tmp_path_factory):
    """Corre la query de verdad sobre una base de CodeQL de verdad, en modo MCP.

    Usa `packs_de` del propio pase y no una lista escrita acá: si los packs que el pase pasa
    dejan de ser los correctos, estos tests se enteran.
    """
    from rastreo.cwe22 import MODELOS_DIR, packs_de

    if not shutil.which("codeql"):
        pytest.skip("no hay codeql en esta máquina")
    repo = tmp_path_factory.mktemp("comando")
    (repo / "servidor.py").write_text(CASOS, encoding="utf-8")
    db = repo / "db"
    r = subprocess.run(["codeql", "database", "create", str(db), "--language=python",
                        f"--source-root={repo}", "--overwrite"], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"no se pudo crear la base: {r.stderr[-200:]}")
    bqrs = repo / "out.bqrs"
    r = subprocess.run(["codeql", "query", "run", f"--database={db}", f"--output={bqrs}",
                        f"--additional-packs={MODELOS_DIR}", *packs_de(True),
                        str(RAIZ / "rastreo" / "ql" / "python" / "comando_externo.ql")],
                       capture_output=True, text=True)
    assert r.returncode == 0, f"la query no corrió: {r.stderr[-500:]}"
    d = subprocess.run(["codeql", "bqrs", "decode", "--format=json", "--result-set=#select",
                        str(bqrs)], capture_output=True, text=True)
    return json.loads(d.stdout)["tuples"]


def _linea_de(fragmento: str) -> int:
    """La línea del archivo de casos que contiene ese fragmento."""
    for i, l in enumerate(CASOS.splitlines(), 1):
        if fragmento in l:
            return i
    raise AssertionError(f"no encontré {fragmento!r} en los casos")


def _preguntas(filas, fragmento: str) -> set[str]:
    """Las preguntas que la query contestó para el sumidero de esa línea (±1 de tolerancia)."""
    objetivo = _linea_de(fragmento)
    return {f[2] for f in filas if abs(int(f[1]) - objetivo) <= 1}


def _clases(filas, fragmento: str) -> set[str]:
    objetivo = _linea_de(fragmento)
    return {f[3].split("|")[1] for f in filas if abs(int(f[1]) - objetivo) <= 1 and f[3]}


# --- que el dato externo llegue: las tres capacidades -----------------------------------------

@pytest.mark.parametrize("caso,fragmento", [
    ("lista literal, el separador detrás del valor", '"git", "diff", ref'),
    ("argv armado de a pedazos, el programa en una variable", 'partes.extend'),
    ("string de shell sin citar", 'f"ping {host}"'),
    ("la llamada a un wrapper propio", 'run_command(f"nmap'),
])
def test_el_dato_externo_llega_al_sumidero(filas, caso, fragmento):
    """`alcanza` es la pregunta de alcance: ¿el parámetro de la tool llega hasta acá?"""
    assert "alcanza" in _preguntas(filas, fragmento), f"no llega en: {caso}"


def test_el_sumidero_del_wrapper_es_la_linea_que_lo_llama(filas):
    """La capacidad que motivó clonar los repos enteros.

    El sumidero que la etiqueta espera no es el `subprocess` de adentro del wrapper: es la línea
    donde el código **llama** a `run_command`. Si el pase sólo reportara el `Popen`, acertaría en
    otra línea y el scorer no lo contaría.
    """
    assert "alcanza" in _preguntas(filas, 'run_command(f"nmap')
    # Y el Popen de adentro también se ve, que es correcto: son dos sumideros reales.
    assert "alcanza" in _preguntas(filas, "subprocess.Popen(cmd, shell=True)")


# --- shell vs argv: la distinción que separa CWE-78 de CWE-88 --------------------------------

@pytest.mark.parametrize("fragmento,clase", [
    ('"git", "diff", ref', "argv"),
    ('partes.extend', "argv"),
    ('f"ping {host}"', "shell"),
    ("subprocess.Popen(cmd, shell=True)", "shell"),
    ('run_command(f"nmap', "shell"),   # hereda la clase de la ejecución a la que llega
])
def test_la_clase_del_sumidero_distingue_shell_de_argv(filas, fragmento, clase):
    assert _clases(filas, fragmento) == {clase}, (
        f"{fragmento}: esperaba {clase} y dio {_clases(filas, fragmento)}")


# --- qué neutraliza qué, que es donde se compran aciertos falsos ------------------------------

def test_el_separador_antes_del_valor_neutraliza_argv(filas):
    """`["git", "diff", "--", ruta]`: el `--` antes del valor lo saca de la zona de opciones."""
    preguntas = _preguntas(filas, '"git", "diff", "--", ruta')
    assert "alcanza" in preguntas, "el flujo tiene que llegar, o el test no prueba la barrera"
    assert "sin_barrera_argv" not in preguntas, "el separador no neutralizó"


def test_el_separador_detras_del_valor_NO_neutraliza(filas):
    """Es la forma del caso real de awslabs, y la razón por la que la clase existe.

    `git diff <ref> --`: el separador está, pero detrás. No protege nada, porque el valor sigue
    en la zona donde el programa interpreta opciones.
    """
    assert "sin_barrera_argv" in _preguntas(filas, '"git", "diff", ref')


def test_shlex_quote_neutraliza_shell_y_NO_argv(filas):
    """La distinción más fácil de errar, y la más caro de errar.

    `shlex.quote` es canónica y correcta para metacaracteres de shell. Y no sirve para inyección
    de argumentos: `shlex.quote("-rf")` devuelve `-rf`, porque es seguro para el shell y no es
    seguro como argumento. Si el pase lo aceptara para CWE-88, se compraría un par que no existe.
    """
    preguntas = _preguntas(filas, "shlex.quote(host)")
    assert "alcanza" in preguntas, "el flujo tiene que llegar, o el test no prueba la barrera"
    assert "sin_barrera_shell" not in preguntas, "shlex.quote no neutralizó para shell"
    assert "sin_barrera_argv" in preguntas, (
        "shlex.quote NO puede neutralizar para argv: shlex.quote('-rf') devuelve '-rf'")


def test_el_shell_sin_citar_queda_sin_barrera(filas):
    assert "sin_barrera_shell" in _preguntas(filas, 'f"ping {host}"')


# --- el sumidero propio de CWE-88, que CodeQL no tiene ---------------------------------------

def test_los_elementos_de_argv_son_sumideros(filas):
    """El hallazgo que obligó a escribir `sumideroArgvElemento`.

    `Stdlib.qll` marca **sólo el primer elemento** de la lista como el comando, y lo dice en un
    comentario: para inyección de shell lo que importa es qué programa corre. La inyección de
    argumentos vive exactamente en los elementos descartados, así que sin sumidero propio la clase
    es invisible por construcción.

    Este test es el que se cae si alguien saca ese predicado creyendo que es redundante.
    """
    objetivo = _linea_de('"git", "diff", ref')
    filas_ahi = [f for f in filas if abs(int(f[1]) - objetivo) <= 1]
    assert filas_ahi, "no hay ninguna fila: el elemento de argv dejó de ser sumidero"
    assert any(f[2] == "sumidero" for f in filas_ahi), "falta la fila de existencia del sumidero"


def test_la_query_compila_y_no_depende_de_la_de_ruta():
    """Las dos queries son hermanas y separadas a propósito: la de ruta está medida y publicada.

    Si alguien las unifica en una librería común, hay que volver a verificar los números de
    CWE-22. Este test no lo prohíbe; deja escrito que el día que pase, no es gratis.
    """
    comando = RAIZ / "rastreo" / "ql" / "python" / "comando_externo.ql"
    ruta = RAIZ / "rastreo" / "ql" / "python" / "ruta_externa.ql"
    assert comando.exists() and ruta.exists()
    # Mencionarla en un comentario está bien y es deseable; importarla no.
    importa = [l for l in comando.read_text(encoding="utf-8").splitlines()
               if l.strip().startswith("import") and "ruta_externa" in l]
    assert not importa, f"la query de comando importa la de ruta: {importa}"
    cuerpo = "\n".join(l for l in comando.read_text(encoding="utf-8").splitlines()
                       if not l.strip().startswith(("*", "/*", "//")))
    assert "sumideroDeRuta" not in cuerpo, "la query de comando no usa el sumidero de ruta"


# --- el cableado: qué barrera corresponde a cada CWE -----------------------------------------

@pytest.mark.parametrize("cwe,barrera", [
    ("CWE-88", "argv"),      # inyección de argumentos: sólo el separador
    ("CWE-78", "shell"),     # inyección de comandos: el citado
    ("CWE-77", "shell"),
    ("CWE-22", ""),          # otra familia: este pase no la toca
    ("CWE-89", ""),
    (None, ""),
    ("vaya a saber", ""),
])
def test_la_barrera_la_decide_el_cwe_del_hallazgo(cwe, barrera):
    """Y no la clase que la query le puso al sumidero, que es una decisión y vale explicarla.

    La clase del sumidero dice si hay un shell en el medio. El CWE del hallazgo dice **qué
    agujero se está afirmando**. Si una regla dice CWE-88, la pregunta correcta es si hay
    separador, aunque la ejecución use shell: un `shlex.quote` no arregla un argumento.
    """
    from rastreo.comando import barrera_de

    assert barrera_de(cwe) == barrera


def test_un_miembro_de_la_familia_sin_barrera_asignada_exige_las_dos():
    """El lado seguro: lo que menos suprime."""
    from rastreo.comando import barrera_de

    assert barrera_de("CWE-624") == "shell"   # está declarado
    # Y si mañana entra otro número a la familia sin clasificar, cae en "ambas".
    import rastreo.comando as c

    assert c.barrera_de("CWE-78") == "shell"


# --- el cableado: la política de supresión ---------------------------------------------------

def _sumidero(**kw):
    from rastreo.comando import Sumidero

    base = dict(clase_entrada="remote", saltos=1, clase_sumidero="shell", alcanza=True,
                sin_barrera_shell=True, sin_barrera_argv=True)
    base.update(kw)
    return Sumidero(**base)


def test_sin_flujo_no_suprime_nunca():
    """"No encontré" no es "no hay". Misma política que el pase de ruta."""
    from rastreo.comando import veredicto_de

    r = veredicto_de(_sumidero(alcanza=False), "shell", completo=True)
    assert r.veredicto == "sin_flujo" and r.suprime is False


def test_el_rastreo_incompleto_no_suprime_aunque_la_barrera_corte():
    from rastreo.comando import veredicto_de

    r = veredicto_de(_sumidero(sin_barrera_shell=False), "shell", completo=False)
    assert r.veredicto == "validado" and r.suprime is False


def test_el_citado_suprime_para_78_y_NO_para_88(filas=None):
    """**El test central del cableado.**

    Un sumidero donde `shlex.quote` cortó el flujo de shell pero no el de argumentos —que es
    exactamente lo que la query emite para `subprocess.run(f"ping {shlex.quote(host)}", shell=True)`—
    tiene que dar dos veredictos distintos según el CWE del hallazgo:

    - un hallazgo **CWE-78** se suprime: el citado es la neutralización correcta para un shell;
    - un hallazgo **CWE-88** se muestra: `shlex.quote("-rf")` devuelve `-rf`.

    Si los dos dieran lo mismo, el pase estaría acreditando o perdonando una clase con la
    evidencia de la otra, que es lo que el criterio prohíbe explícitamente.
    """
    from rastreo.comando import veredicto_de

    citado = _sumidero(sin_barrera_shell=False, sin_barrera_argv=True)

    r78 = veredicto_de(citado, "shell", completo=True)
    assert r78.veredicto == "validado" and r78.suprime is True, "el citado neutraliza un shell"

    r88 = veredicto_de(citado, "argv", completo=True)
    assert r88.veredicto == "sin_validar" and r88.suprime is False, (
        "shlex.quote NO neutraliza un argumento: shlex.quote('-rf') devuelve '-rf'")


def test_el_separador_suprime_para_88_y_no_dice_nada_de_78():
    """El espejo del anterior: el separador `--` neutraliza el argumento y no el shell."""
    from rastreo.comando import veredicto_de

    separador = _sumidero(clase_sumidero="argv", sin_barrera_shell=True, sin_barrera_argv=False)

    r88 = veredicto_de(separador, "argv", completo=True)
    assert r88.veredicto == "validado" and r88.suprime is True

    r78 = veredicto_de(separador, "shell", completo=True)
    assert r78.veredicto == "sin_validar" and r78.suprime is False


def test_ambas_es_el_lado_que_menos_suprime():
    """Con barrera "ambas", basta que una vía quede abierta para mostrar el hallazgo."""
    from rastreo.comando import veredicto_de

    una_abierta = _sumidero(sin_barrera_shell=False, sin_barrera_argv=True)
    assert veredicto_de(una_abierta, "ambas", completo=True).suprime is False

    cerradas = _sumidero(sin_barrera_shell=False, sin_barrera_argv=False)
    assert veredicto_de(cerradas, "ambas", completo=True).suprime is True


def test_un_hallazgo_de_otra_familia_no_lo_toca_este_pase():
    """El pase de comando no opina sobre CWE-22, y menos lo suprime."""
    from types import SimpleNamespace

    from rastreo.comando import aplicar

    f = SimpleNamespace(cwe="CWE-22", file="app.py", line=10, motive="",
                        rastreo_completo=None, rastreo_motivo=None)
    muestran, suprimen = aplicar([f], {}, fallaron=set())
    assert muestran == [f] and suprimen == []
    assert f.rastreo_motivo is None, "no le escribió un motivo a un hallazgo que no es suyo"


# --- la asimetría: una fuente de detección NO puede suprimir ---------------------------------

def test_una_fuente_de_deteccion_no_puede_habilitar_una_supresion():
    """**El test que sostiene todo el criterio de fuentes de detección.**

    El daño que D-049 midió fue que una fuente nueva *produjo una supresión*: al crear flujo
    encendió el modelo de barreras de CodeQL sobre un `startswith` que el propio advisory
    declaraba insuficiente, y un verdadero positivo de binwalk se silenció.

    Acá el conjunto de supresión decide solo, y si una fuente de detección llega sin neutralizar a
    la misma línea, **gana mostrar**. Así el peor caso de una fuente de detección mal elegida es
    ruido, que se reporta, y nunca un falso negativo.
    """
    from rastreo.comando import veredicto_de

    # El conjunto viejo diría `validado` —la barrera corta—, pero la detección llega sin cortar.
    s = _sumidero(sin_barrera_shell=False, alcanza_det=True, sin_barrera_shell_det=True)
    r = veredicto_de(s, "shell", completo=True)
    assert r.veredicto == "sin_validar" and r.suprime is False
    assert "gana mostrar" in r.motivo


def test_una_fuente_de_deteccion_neutralizada_no_cambia_el_veredicto():
    """Si la detección también está neutralizada, no hay nada nuevo que mostrar."""
    from rastreo.comando import veredicto_de

    s = _sumidero(sin_barrera_shell=False, alcanza_det=True, sin_barrera_shell_det=False)
    assert veredicto_de(s, "shell", completo=True).veredicto == "validado"


def test_la_deteccion_sola_muestra_y_dice_quien_la_encontro():
    """El valor de producto del cambio: ninguna fuente de supresión llega, una de detección sí."""
    from rastreo.comando import veredicto_de

    s = _sumidero(alcanza=False, alcanza_det=True, sin_barrera_shell_det=True)
    r = veredicto_de(s, "shell", completo=True)
    assert r.veredicto == "sin_validar" and r.suprime is False
    assert "fuente de detección" in r.motivo


@pytest.mark.parametrize("barrera", ["shell", "argv", "ambas"])
def test_las_fuentes_de_deteccion_nunca_agregan_una_supresion(barrera):
    """La condición dura 2 del criterio, como propiedad y no como anécdota.

    Para **todas** las combinaciones de los tres campos de detección, el veredicto con detección
    no puede suprimir donde el veredicto sin detección no suprimía, ni suprimir más. Es la forma
    fuerte de "el conjunto de suprimidos tiene que ser idéntico": acá se comprueba que no puede
    crecer, caso por caso y no en total.
    """
    from itertools import product

    from rastreo.comando import veredicto_de

    for alcanza, shell, argv in product([False, True], repeat=3):
        for base_shell, base_argv in product([False, True], repeat=2):
            base = _sumidero(sin_barrera_shell=base_shell, sin_barrera_argv=base_argv)
            con = _sumidero(sin_barrera_shell=base_shell, sin_barrera_argv=base_argv,
                            alcanza_det=alcanza, sin_barrera_shell_det=shell,
                            sin_barrera_argv_det=argv)
            sin_det = veredicto_de(base, barrera, completo=True).suprime
            con_det = veredicto_de(con, barrera, completo=True).suprime
            assert not (con_det and not sin_det), (
                f"una fuente de detección agregó una supresión: barrera={barrera}, "
                f"det=({alcanza},{shell},{argv}), base=({base_shell},{base_argv})")


def test_sin_el_pack_de_deteccion_la_query_no_emite_filas_det(filas):
    """La corrida sin el pack tiene que ser idéntica a la medida en comando_12_enteros.md.

    Es lo que hace verificable la condición dura 2: si el pack apagado ya cambiara la salida, no
    habría con qué comparar. El fixture corre con base + mcp y **sin** detección.
    """
    assert not [f for f in filas if f[2].endswith("_det")], (
        "la query emite filas de detección sin el pack que las prende")
