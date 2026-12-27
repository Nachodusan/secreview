"""Mueve un hallazgo de path traversal a la línea donde se ARMA la ruta.

El problema que resuelve, medido sobre `corpus/path_traversal/cases/dev`: la herramienta
encuentra el archivo correcto y adentro señala el `open()`, mientras que el arreglo va
donde la ruta se compone. En 14 de los 21 pares de dev la línea que el arreglo de upstream
cambia es la de composición, no la del uso; eso se cuenta de los diffs de upstream, que no
dependen ni del etiquetado ni de lo que reporta Semgrep.

Para quien recibe el hallazgo el efecto es el que importa: `target_path.open("wb")` es
donde explota, pero `target_path = base / path` es donde se escribe la guarda. Apuntar al
uso obliga al que lee a buscar hacia atrás solo.

Es deliberadamente conservador: solo mueve cuando encuentra, dentro de la misma función y a
pocas líneas, una asignación que compone una ruta con una variable que el sumidero usa. Si
no la encuentra, no toca nada. Sobre dev mueve 7 de 104 hallazgos, gana 2 casos y no pierde
ninguno.

No se aplica dentro de `sarif_to_origins` a propósito: `mcp_server/fixes.py` compara
`(rule_id, línea)` contra el hit original para verificar que un parche saca el hallazgo, y
mover la línea ahí rompería esa comprobación.
"""

from __future__ import annotations

import re
from pathlib import Path

from scoring.cwe import same_family
from triage.models import Origin

# La familia de path traversal, la misma taxonomía que usan llm_audit y el corpus.
FAMILIA_RUTA = ("CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-59", "CWE-73")

# Cuántas líneas hacia atrás se busca. Más que esto deja de ser "la línea de al lado" y
# empieza a ser adivinar.
MAX_ATRAS = 25

# Componer una ruta: unir partes o normalizar el resultado de unirlas.
COMPONE = re.compile(
    r"os\.path\.join\(|posixpath\.join\(|ntpath\.join\(|\.joinpath\(|"
    r"\bPath\([^)]*\)\s*/|[\w\]\)]\s*/\s*[\w\"'(]|"
    r"os\.path\.normpath\(|os\.path\.abspath\(|os\.path\.realpath\(|"
    r"f[\"'][^\"']*\{[^}]*\}[^\"']*/|\+\s*[\"']/|[\"']/[\"']\s*\+"
)
_DEF = re.compile(r"^\s*(async\s+)?(def|function)\s|^\s*[\w$]+\s*[:=]\s*(async\s+)?function\b")
_ASIGNA = re.compile(r"^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(.+)$")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")


def es_de_ruta(cwe: str | None) -> bool:
    return any(same_family(cwe, f) for f in FAMILIA_RUTA)


def linea_de_composicion(lineas: list[str], n: int, *, max_atras: int = MAX_ATRAS) -> int | None:
    """La línea (1-based) donde se arma la ruta que usa la línea `n`, o None.

    None también cuando `n` YA es la composición: no hay nada que mover.
    """
    if not 1 <= n <= len(lineas):
        return None
    objetivo = lineas[n - 1]
    sin_comentario = objetivo.split("#")[0]
    if COMPONE.search(objetivo) and "=" in sin_comentario:
        return None                       # ya apunta a donde se arma
    usados = set(_IDENT.findall(objetivo))
    for i in range(n - 2, max(-1, n - 2 - max_atras), -1):
        if _DEF.match(lineas[i]):
            return None                   # no cruzar a otra función
        m = _ASIGNA.match(lineas[i])
        if m and m.group(1) in usados and COMPONE.search(m.group(2)):
            return i + 1
    return None


def mover_a_la_composicion(origins: list[Origin], repo: Path) -> tuple[list[Origin], int]:
    """Reubica los hallazgos de ruta en su línea de composición. Devuelve (origins, movidos).

    Lo que se movió queda dicho en `reasoning` —que es lo que ve el usuario— y también en
    `linea_de_uso`, que es el mismo dato en un campo, para que el pase de rastreo no tenga que
    leer prosa: CodeQL pone su sumidero en el uso y no en la composición.
    """
    salida, movidos = [], 0
    cache: dict[str, list[str] | None] = {}
    for o in origins:
        if not es_de_ruta(o.cwe):
            salida.append(o)
            continue
        if o.file not in cache:
            f = repo / o.file
            try:
                cache[o.file] = f.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[o.file] = None
        lineas = cache[o.file]
        nueva = linea_de_composicion(lineas, o.line) if lineas else None
        if nueva is None or nueva == o.line:
            salida.append(o)
            continue
        movidos += 1
        salida.append(o.model_copy(update={
            "line": nueva,
            "linea_de_uso": o.line,
            "reasoning": f"{o.reasoning} La ruta se usa en la línea {o.line}; el hallazgo "
                         f"apunta acá, que es donde se arma y donde va la guarda.",
        }))
    return salida, movidos
