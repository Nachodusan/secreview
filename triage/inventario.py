"""Inventario: un aviso por **tool** que ejecuta comandos, en vez de N hallazgos iguales.

## Por qué existe

Está medido tres veces por caminos independientes que **en una plataforma de agentes el constructo
peligroso es el producto**: 16 de 19 hallazgos de una corrida salían de un solo repositorio, 157 de
168 de otra los juntan cuatro, y la prueba de campo lo dijo antes con una regla de traversal.
Cuarenta y cinco avisos que dicen lo mismo no son cuarenta y cinco hallazgos: son **uno**, dicho
cuarenta y cinco veces. Un revisor que abre eso cierra la herramienta.

## Qué cambia, y qué no

**No cambia la detección.** Los hallazgos de abajo se conservan enteros dentro del aviso; lo único
que cambia es cómo se presentan. `misma_deteccion()` lo comprueba comparando el multiconjunto de
`(archivo, línea, familia)` **elemento por elemento**, y hay un test que lo exige: si el agrupado
perdiera un hallazgo y agregara otro, el total daría igual y no sería lo mismo.

**Entra apagado.** Prenderlo por default es un punto de parada del plan, no una decisión de este
módulo. El criterio está en `results/inventario/criterio.md`.

## Alcance: Python

La función que encierra una línea se resuelve con `ast`. **JS/TS no está cubierto** y queda
declarado: sin parser, resolverlo con expresiones regulares daría agrupados mal hechos, y un
agrupado mal hecho **esconde** hallazgos, que es peor que no agrupar.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path

from scoring.cwe import normalize_cwe, same_family

# La familia que se agrupa. Un CWE-22 dentro de la misma tool NO entra acá: son dos problemas
# distintos y juntarlos esconde uno (condición dura 3 del criterio).
FAMILIA = "CWE-78"

# Los decoradores que marcan una tool, y los módulos que la hacen una tool de agente. Es la MISMA
# definición que `esToolMcp` y `esToolDeAgente` en `rastreo/ql/python/comando_externo.ql`, para que
# las dos mitades del motor no discrepen sobre qué es una tool.
DECORADORES = {"tool", "function_tool"}
FRAMEWORKS = ("fastmcp", "mcp.server", "mcp.", "agents", "langchain", "crewai", "llama_index")


@dataclass
class Aviso:
    """Un aviso por tool, con los hallazgos que lo sostienen adentro."""

    archivo: str
    tool: str
    desde: int
    hasta: int
    hallazgos: list = field(default_factory=list)

    @property
    def mensaje(self) -> str:
        n = len(self.hallazgos)
        return (f"la tool '{self.tool}' ejecuta comandos con argumentos que elige el modelo: "
                f"{n} línea{'s' if n != 1 else ''} en {self.archivo} "
                f"({', '.join(str(h.line) for h in self.hallazgos)}). "
                f"Si esta tool existe para eso, el aviso es informativo; si no, cada línea es un "
                f"camino de inyección.")


def _nombre_de_decorador(d: ast.expr) -> str | None:
    objetivo = d.func if isinstance(d, ast.Call) else d
    if isinstance(objetivo, ast.Attribute):
        return objetivo.attr
    if isinstance(objetivo, ast.Name):
        return objetivo.id
    return None


def _importa_framework(arbol: ast.Module) -> bool:
    for n in ast.walk(arbol):
        if isinstance(n, ast.Import):
            if any(a.name.startswith(FRAMEWORKS) for a in n.names):
                return True
        elif isinstance(n, ast.ImportFrom) and n.module:
            if n.module.startswith(FRAMEWORKS):
                return True
    return False


def tools_de(texto: str) -> list[tuple[str, int, int]]:
    """`(nombre, desde, hasta)` de cada tool del archivo. Lista vacía si no parsea.

    Un archivo que no parsea **no agrupa nada**: el lado seguro es dejar los hallazgos como están.
    """
    try:
        arbol = ast.parse(texto)
    except SyntaxError:
        return []
    if not _importa_framework(arbol):
        return []
    out = []
    for n in ast.walk(arbol):
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not any(_nombre_de_decorador(d) in DECORADORES for d in n.decorator_list):
            continue
        # `end_lineno` del propio `FunctionDef` ya cubre todo el cuerpo. Caminar el árbol para
        # buscarlo era peor: `ast.walk` devuelve nodos sin `lineno` —`arguments`, por ejemplo— y
        # reventaba. Lo encontró un test.
        fin = getattr(n, "end_lineno", None) or n.lineno
        out.append((n.name, n.lineno, fin))
    return out


def agrupar(findings: list, leer_archivo) -> tuple[list[Aviso], list]:
    """(avisos, hallazgos que quedan sueltos).

    `leer_archivo(ruta) -> str | None` desacopla el disco, para que el test no necesite un repo.
    Un hallazgo que no es de la familia, o que no cae dentro de una tool, **queda suelto y
    entero**: son las condiciones duras 2 y 3 del criterio.
    """
    cache: dict[str, list[tuple[str, int, int]]] = {}
    por_tool: dict[tuple[str, str], Aviso] = {}
    sueltos = []

    for f in findings:
        cwe = normalize_cwe(getattr(f, "cwe", None))
        if not cwe or not same_family(cwe, FAMILIA):
            sueltos.append(f)
            continue
        if f.file not in cache:
            texto = leer_archivo(f.file)
            cache[f.file] = tools_de(texto) if texto else []
        tool = next(((n, d, h) for n, d, h in cache[f.file] if d <= f.line <= h), None)
        if tool is None:
            sueltos.append(f)
            continue
        nombre, desde, hasta = tool
        clave = (f.file, nombre)
        if clave not in por_tool:
            por_tool[clave] = Aviso(archivo=f.file, tool=nombre, desde=desde, hasta=hasta)
        por_tool[clave].hallazgos.append(f)

    return list(por_tool.values()), sueltos


def misma_deteccion(antes: list, avisos: list[Aviso], sueltos: list) -> bool:
    """La condición dura 1: el multiconjunto de hallazgos es idéntico antes y después.

    Se compara **elemento por elemento** y no la cantidad: perder uno y agregar otro da el mismo
    total y no es lo mismo.
    """
    def clave(f):
        cwe = normalize_cwe(getattr(f, "cwe", None))
        from scoring.cwe import family_label
        return (f.file, f.line, family_label(cwe) if cwe else None)

    despues = [h for a in avisos for h in a.hallazgos] + list(sueltos)
    return sorted(map(clave, antes)) == sorted(map(clave, despues))
