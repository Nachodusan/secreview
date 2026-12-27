"""¿Este archivo es un test? Una sola regla, en un solo lugar, importada por quien la necesite.

## Por qué existe

Medido sobre la prueba de campo en 5 servidores MCP populares: de **717 hallazgos, 366 están en
archivos de test — el 51 %** (`results/inventario/campo.md`). Un `subprocess.run` en
`tests/test_docker_healthcheck.py` no es un camino de ataque: es un test que arranca un contenedor.
La prueba de campo ya había concluido que los 592 hallazgos revisados a mano eran "falsos positivos
o features"; ese 51 % dice **de dónde salía la mitad**.

## Por segmentos, nunca por substring

`src/testing_utils.py`, `app/latest/handler.py` y `contest/views.py` contienen la palabra "test" y
son **código de producto**. Una regla por substring los degradaría, que es exactamente lo contrario
de lo que se busca. Por eso la expresión está anclada a **segmentos de ruta** y a **nombres de
archivo** completos, y hay tests con esos tres casos.

## Degrada, no excluye

Un hallazgo en un archivo de test **sigue estando**, marcado y ordenado al final. La evidencia no
alcanzaba para elegir entre degradar y excluir —de los 305 sumideros de ground truth de los corpus,
**0** están en archivos de test, así que las dos opciones pasan la condición de "cero aciertos
perdidos"—, y ese 0 es **parcialmente circular**: los corpus salen de advisories, y un advisory no
reporta bugs en tests.

Así que se eligió por el **modo de falla**: un hallazgo degradado que resulte real sigue estando y
alguien lo encuentra; uno excluido se perdió y nadie se entera. El criterio está en
`results/tests_vs_producto/criterio.md`. Excluir queda como opción del cliente, no como default.
"""

from __future__ import annotations

import re

# Segmentos de directorio que marcan un árbol de tests, y nombres de archivo de test. Anclados:
# `(^|/)` al principio y `$` al final donde corresponde.
_ES_TEST = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|simulator_tests|testing)/"
    r"|(^|/)(test_[^/]+|conftest)\.py$"
    r"|(^|/)[^/]+_test\.(py|go|rb)$"
    r"|(^|/)[^/]+\.(test|spec)\.(js|jsx|ts|tsx|mjs|cjs)$"
)


def es_archivo_de_test(ruta: str) -> bool:
    """True si la ruta es de un archivo de test, por segmento o por nombre."""
    return bool(_ES_TEST.search(str(ruta).replace("\\", "/")))


def separar(findings: list) -> tuple[list, list]:
    """`(de_producto, de_test)`. **No borra nada**: reparte.

    El llamador decide qué hace con los de test —marcarlos, ordenarlos al final, colapsarlos—. Lo
    que este módulo garantiza es que la suma de las dos listas es exactamente la entrada, que es la
    condición dura 2 del criterio y lo que vuelve la degradación reversible.
    """
    producto, de_test = [], []
    for f in findings:
        (de_test if es_archivo_de_test(getattr(f, "file", "")) else producto).append(f)
    return producto, de_test


def mismo_conjunto(antes: list, producto: list, de_test: list) -> bool:
    """La condición dura 2: degradar no puede cambiar el conjunto de hallazgos.

    Se compara **elemento por elemento** y no la cantidad: si se perdiera uno y se agregara otro, el
    total daría igual y no sería lo mismo. Si esto fuera False, no sería una degradación: sería una
    exclusión disfrazada.
    """
    def clave(f):
        return (getattr(f, "file", None), getattr(f, "line", None), getattr(f, "cwe", None))

    return sorted(map(clave, antes)) == sorted(map(clave, producto + de_test))
