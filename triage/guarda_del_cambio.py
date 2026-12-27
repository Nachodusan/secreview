"""¿Este cambio agregó, en la misma función y antes de esta línea, un chequeo que corta?

Criterio: `results/guardas/criterio_mecanismo.md` (E5b-2), escrito antes que este archivo. Sale
de D-086: de los avisos que sobreviven a un arreglo, la causa más común es que el arreglo es una
guarda —un chequeo puesto antes del sumidero— y el motor sigue viendo el sumidero.

**Este módulo no está conectado a nada.** No calla avisos, no cambia informes y ningún módulo de
producción lo importa (hay un test que lo verifica). Es un detector suelto, para medir.

**Sólo mira lo que el cambio agrega.** Una guarda que ya estaba no cuenta: D-086 mostró que por la
forma no se distingue una guarda que alcanza de una que no, y que varias mitades vulnerables ya
tenían una. Por lo mismo, **no dice que algo esté arreglado**: dice que hay un chequeo nuevo.

Es texto, no análisis: mira líneas e indentación. Una guarda escrita de una forma rara se le
escapa. Lo que no puede hacer es inventar una.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from agent.diff import FileDiff
from triage.suppress import FunctionLocator

# Cuántas líneas hacia abajo se busca el corte de un condicional.
ALCANCE_DEL_BLOQUE = 12
# Sin función contenedora (código a nivel de módulo) se mira esta ventana hacia arriba.
VENTANA_SIN_FUNCION = 40

_CONDICIONAL = re.compile(r"^\s*(?:\}\s*)?(?:if|elif|else\s+if)\b(.*)$")
_CORTE = re.compile(r"(?<![\w.])(?:raise|throw|return|continue|break)\b|\b(?:sys\.exit|process\.exit|abort)\s*\(")
# Los nombres del criterio. Se comparan **por palabra** del nombre (`validate_server_name` →
# validate, server, name), no por subcadena: el criterio dice «contiene», y leído al pie de la
# letra `checkout(rama)` contaría como `check`. Es más estricto que el criterio y se decidió antes
# de correr nada; va declarado en el informe.
_VERBOS = {"validate", "verify", "check", "ensure", "sanitize", "assert", "guard"}
_TRAS_IS = {"valid", "safe", "allowed"}
_PARTES = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def es_validador(nombre: str) -> bool:
    """¿El nombre de la función dice que valida? `validate_x`, `checkOrigin`, `is_safe_path`…"""
    partes = [p.lower() for p in _PARTES.findall(nombre)]
    if any(p in _VERBOS or (p.endswith("s") and p[:-1] in _VERBOS) for p in partes):
        return True
    return any(a == "is" and b in _TRAS_IS for a, b in zip(partes, partes[1:]))


# Una llamada como sentencia: `f(x)`, `await f(x)`, `y = f(x)`, `const y = await obj.f(x)`.
_LLAMADA = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?(?:[\w.\[\]'\"]+\s*(?::\s*[\w.\[\]<>| ]+)?=\s*)?(?:await\s+)?"
    r"(?P<nombre>[\w.]+)\s*\(")
_PALABRAS = {"if", "elif", "else", "not", "and", "or", "is", "in", "none", "null", "undefined", "true",
             "false", "return", "raise", "throw", "await", "const", "let", "var", "typeof", "new", "self",
             "this", "for", "while", "try", "with", "as"}
_NOMBRE = re.compile(r"[A-Za-z_$][\w$]*")
# «Sólo pregunta si existe»: `if not x:`, `if x is None:`, `if (!x)`, `if (x == null)`, `=== undefined`.
_SOLO_EXISTENCIA = re.compile(
    r"^\s*\(?\s*(?:not\s+|!\s*)?[\w.\[\]'\"$]+\s*"
    r"(?:(?:is\s+not|is|===?|!==?)\s*(?:None|null|undefined|\"\"|''))?\s*\)?\s*[:{]?\s*$"
    r"|^\s*\(?\s*typeof\s+[\w.$]+\s*[!=]==?\s*['\"]undefined['\"]\s*\)?\s*[:{]?\s*$")


@dataclass(frozen=True)
class Chequeo:
    linea: int
    clase: str            # "condicional_que_corta" | "llamada_a_validador"
    texto: str
    comparte_nombre: bool  # ¿usa algún nombre que también está en la línea del hallazgo?


def _sangria(texto: str) -> int:
    return len(texto) - len(texto.lstrip(" \t"))


def _nombres(texto: str) -> set[str]:
    return {n for n in _NOMBRE.findall(texto) if len(n) > 1 and n.lower() not in _PALABRAS}


def _condicion_completa(lineas: list[str], i: int) -> tuple[str, int]:
    """El texto de la condición que abre en `lineas[i]`, aunque ocupe varias líneas, y dónde termina."""
    m = _CONDICIONAL.match(lineas[i])
    cond = m.group(1) if m else ""
    j = i
    while cond.count("(") > cond.count(")") and j + 1 < len(lineas) and j - i < 6:
        j += 1
        cond += " " + lineas[j].strip()
    return cond, j


def _solo_la_condicion(cond: str) -> str:
    """De `(x === undefined) return null;` o `not x: raise …`, sólo lo que se pregunta."""
    cond = cond.strip()
    nivel = 0
    for k, c in enumerate(cond):
        if c in "([{":
            nivel += 1
        elif c in ")]}":
            nivel -= 1
            if nivel == 0 and cond.startswith("("):
                return cond[:k + 1]          # JS/TS: el paréntesis que abre el `if`
        elif c == ":" and nivel == 0 and not cond.startswith("("):
            return cond[:k]                  # Python: hasta los dos puntos
    return cond


def _corta(lineas: list[str], i: int, fin_cond: int, tope: int) -> bool:
    """¿El bloque del condicional que abre en `lineas[i]` tiene un corte antes de `tope` (índice)?"""
    cabecera = " ".join(lineas[i:fin_cond + 1])
    # En la misma línea: `if (x) throw …;` / `if x: raise …` / `if (x) return;`
    resto = cabecera.split(":", 1)[1] if ":" in cabecera and not cabecera.rstrip().endswith(("{", ":")) else ""
    if _CORTE.search(resto) or re.search(r"\)\s*\{?\s*(?:return|throw|continue|break)\b", cabecera):
        return True
    base = _sangria(lineas[i])
    for k in range(fin_cond + 1, min(len(lineas), fin_cond + 1 + ALCANCE_DEL_BLOQUE, tope)):
        t = lineas[k]
        if not t.strip():
            continue
        if _sangria(t) <= base and not t.strip().startswith((")", "]", "}")):
            return False            # se cerró el bloque sin cortar
        if _sangria(t) > base and _CORTE.search(t):
            return True
    return False


def chequeos_agregados(diff: list[FileDiff], repo: Path, archivo: str, linea: int,
                       locator: FunctionLocator | None = None) -> list[Chequeo]:
    """Los chequeos que cortan y que `diff` agrega en `archivo`, en la función de `linea` y antes de ella.

    Devuelve `[]` si el archivo es nuevo en el diff: cuando todo es «agregado» no se puede saber
    qué sumó el cambio.
    """
    fd = next((f for f in diff if f.path == archivo), None)
    if fd is None or fd.old_path is None or fd.deleted:
        return []
    ruta = repo / archivo
    if not ruta.is_file():
        return []
    lineas = ruta.read_text(encoding="utf-8", errors="replace").splitlines()
    if not 0 < linea <= len(lineas):
        return []
    scope = (locator or FunctionLocator(repo)).scope_at(archivo, linea)
    desde = scope.start if scope is not None else max(1, linea - VENTANA_SIN_FUNCION)
    agregadas = {ln for h in fd.hunks for ln, _ in h.added if desde <= ln < linea}
    if not agregadas:
        return []
    del_hallazgo = _nombres(lineas[linea - 1])
    encontrados: list[Chequeo] = []
    for ln in sorted(agregadas):
        texto = lineas[ln - 1]
        i = ln - 1
        if _CONDICIONAL.match(texto):
            cond, fin = _condicion_completa(lineas, i)
            if _SOLO_EXISTENCIA.match(_solo_la_condicion(cond)):
                continue
            if _corta(lineas, i, fin, linea - 1):
                encontrados.append(Chequeo(ln, "condicional_que_corta", texto.strip()[:200],
                                           bool(_nombres(cond) & del_hallazgo)))
            continue
        m = _LLAMADA.match(texto)
        if m and es_validador(m.group("nombre").rsplit(".", 1)[-1]):
            encontrados.append(Chequeo(ln, "llamada_a_validador", texto.strip()[:200],
                                       bool(_nombres(texto[m.end():]) & del_hallazgo)))
    return encontrados
