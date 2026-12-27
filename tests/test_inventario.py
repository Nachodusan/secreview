"""El inventario: un aviso por tool, y la detección intacta.

Lo que estos tests fijan, en orden de importancia:

1. **Que la detección no cambie.** Es la condición dura 1 del criterio
   (`results/inventario/criterio.md`) y lo único que vuelve honesto el "es sólo presentación":
   el multiconjunto de hallazgos tiene que ser idéntico antes y después, **elemento por
   elemento**. Perder uno y agregar otro da el mismo total y no es lo mismo.
2. **Que lo que no es de la familia no se toque.** Un CWE-22 dentro de la misma tool no entra al
   aviso de comandos: son dos problemas distintos y juntarlos esconde uno.
3. **Que un archivo que no parsea no agrupe nada.** El lado seguro es dejar los hallazgos como
   están, no inventar un agrupado sobre un árbol que no se pudo leer.
"""

from dataclasses import dataclass

from triage.inventario import Aviso, agrupar, misma_deteccion, tools_de

FUENTE = '''
from fastmcp import FastMCP
import subprocess

mcp = FastMCP("demo")


@mcp.tool()
def ejecutar(cmd: str) -> str:
    subprocess.run(f"sh -c {cmd}", shell=True)
    subprocess.run(f"bash -c {cmd}", shell=True)
    return "ok"


@mcp.tool()
def leer(ruta: str) -> str:
    return open(ruta).read()


def no_es_tool(cmd: str) -> str:
    subprocess.run(cmd, shell=True)
    return "ok"
'''


@dataclass
class H:
    file: str
    line: int
    cwe: str


def leer(_):
    return FUENTE


def test_reconoce_las_tools_y_su_rango():
    tools = {n: (d, h) for n, d, h in tools_de(FUENTE)}
    assert set(tools) == {"ejecutar", "leer"}, f"reconoció {set(tools)}"
    d, h = tools["ejecutar"]
    assert d < 10 <= h, "el rango de la tool no cubre su cuerpo"


def test_un_archivo_sin_framework_no_tiene_tools():
    """Sin import de un framework de agentes, un decorador llamado `tool` no alcanza.

    Es la misma condición que la query de comando: lo que vuelve externa la entrada es que un
    modelo elija el valor, y eso lo declara el framework, no el nombre del decorador.
    """
    sin_import = FUENTE.replace("from fastmcp import FastMCP", "")
    assert tools_de(sin_import) == []


def test_agrupa_las_dos_lineas_de_una_tool_en_un_aviso():
    hs = [H("a.py", 10, "CWE-78"), H("a.py", 11, "CWE-78")]
    avisos, sueltos = agrupar(hs, leer)
    assert len(avisos) == 1 and not sueltos
    assert avisos[0].tool == "ejecutar"
    assert len(avisos[0].hallazgos) == 2
    assert "ejecutar" in avisos[0].mensaje and "2 líneas" in avisos[0].mensaje


def test_la_deteccion_no_cambia():
    """**La condición dura 1.** Sin esto, "es sólo presentación" es una promesa."""
    hs = [H("a.py", 10, "CWE-78"), H("a.py", 11, "CWE-78"), H("a.py", 17, "CWE-22"),
          H("a.py", 21, "CWE-78")]
    avisos, sueltos = agrupar(hs, leer)
    assert misma_deteccion(hs, avisos, sueltos), "el agrupado cambió el conjunto de hallazgos"


def test_lo_que_no_es_de_la_familia_queda_suelto():
    """Un CWE-22 adentro de una tool no entra al aviso de comandos."""
    hs = [H("a.py", 10, "CWE-78"), H("a.py", 17, "CWE-22")]
    avisos, sueltos = agrupar(hs, leer)
    assert len(avisos) == 1 and len(avisos[0].hallazgos) == 1
    assert [s.cwe for s in sueltos] == ["CWE-22"]


def test_un_hallazgo_fuera_de_toda_tool_queda_suelto():
    """La línea 21 está en `no_es_tool`, que no es una tool: el hallazgo no se agrupa."""
    hs = [H("a.py", 21, "CWE-78")]
    avisos, sueltos = agrupar(hs, leer)
    assert not avisos and len(sueltos) == 1


def test_un_archivo_que_no_parsea_no_agrupa_nada():
    hs = [H("roto.py", 10, "CWE-78")]
    avisos, sueltos = agrupar(hs, lambda _: "def (((")
    assert not avisos and len(sueltos) == 1
    assert misma_deteccion(hs, avisos, sueltos)


def test_dos_tools_del_mismo_archivo_dan_dos_avisos():
    hs = [H("a.py", 10, "CWE-78"), H("a.py", 17, "CWE-78")]
    avisos, _ = agrupar(hs, leer)
    assert {a.tool for a in avisos} == {"ejecutar", "leer"}
