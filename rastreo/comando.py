"""El pase de rastreo para la familia de inyección de comandos: CWE-77, 78, 88 y 624.

Hermano de `cwe22.py`, con el mismo protocolo de filas y los mismos packs, y con **una diferencia
de fondo**: acá hay **dos** barreras distintas y la que corresponde depende del CWE del hallazgo.

- Para **shell** (CWE-77, 78, 624) la neutralización es el citado: `shlex.quote` y lo que CodeQL
  ya modela para `command-injection`.
- Para **argumentos** (CWE-88) el citado **no sirve**: `shlex.quote("-rf")` devuelve `-rf`, que es
  seguro para el shell y no es seguro como argumento. Lo único que neutraliza es el separador
  `--` colocado antes del valor.

Por eso el mapa guarda las dos respuestas y el veredicto se arma **por hallazgo**, no por línea.
Un mapa con una sola barrera obligaría a elegir una de las dos clases y acreditaría mal la otra.

**Nace apagado**, como el de ruta: lo prende el mismo flag. Y ningún número de estas clases se
publica sin la corrida del holdout de `mcp_servers`, que es la condición del criterio
(`results/rastreo/criterio_cwe78_cwe88.md`).
"""

from __future__ import annotations

from dataclasses import dataclass

from scoring.cwe import cwe_number, normalize_cwe, same_family

from rastreo.cwe22 import (LENGUAJE_POR_EXT, MAX_SALTOS, TOLERANCIA, TOPE_PARAMETROS_MCP, _filas,
                           _tope_de, lenguaje_de)
from rastreo.models import Rastreo

QUERY = "comando_externo.ql"

# La familia entera, en el vocabulario de `scoring/cwe_families.yaml`: os_command_injection, que
# tiene 77, 78, 88 y 624 desde el commit de importación del proyecto (D-057).
FAMILIA_COMANDO = "CWE-78"

# Los CWE cuya neutralización es el citado de shell. El resto de la familia —hoy sólo 88— usa la
# barrera del separador. 624 es "executable regular expression", que entra por familia; si algún
# día aparece un caso, conviene mirarlo antes de darlo por shell.
CWE_DE_SHELL = {77, 78, 624}
CWE_DE_ARGUMENTO = {88}


@dataclass(frozen=True)
class Sumidero:
    """Lo que la query vio en una línea, con las dos barreras separadas."""

    clase_entrada: str | None
    saltos: int
    clase_sumidero: str          # "shell" o "argv", como la clasificó la query
    alcanza: bool
    sin_barrera_shell: bool
    sin_barrera_argv: bool
    # Las fuentes de DETECCIÓN, separadas a propósito: detectan y no pueden suprimir nunca
    # (`results/rastreo/criterio_fuentes_deteccion.md`). Van en campos propios y no mezcladas,
    # porque la asimetría tiene que poder comprobarse en el código y no sólo prometerse.
    alcanza_det: bool = False
    sin_barrera_shell_det: bool = False
    sin_barrera_argv_det: bool = False


def barrera_de(cwe: str | None) -> str:
    """Qué barrera corresponde al CWE de un hallazgo: "shell", "argv", o "" si no es de la familia.

    Lo que NO se hace: elegir por la clase que la query le puso al sumidero. La clase del sumidero
    dice si hay un shell en el medio; el CWE del hallazgo dice qué agujero se está afirmando. Si
    una regla dice CWE-88, la pregunta correcta es si hay separador, aunque el sumidero use shell.
    """
    # Se normaliza ANTES de preguntar por la familia: `same_family` levanta `ValueError` con un
    # CWE que no se puede interpretar, y un hallazgo con el campo sucio no puede tirar el pase
    # abajo. Lo encontró un test, no una corrida.
    canonico = normalize_cwe(cwe) if cwe is not None else None
    if canonico is None or not same_family(canonico, FAMILIA_COMANDO):
        return ""
    n = cwe_number(canonico)
    if n in CWE_DE_ARGUMENTO:
        return "argv"
    if n in CWE_DE_SHELL:
        return "shell"
    # Un miembro de la familia que no está en ninguna de las dos listas: el lado seguro es exigir
    # las dos barreras, que es lo que menos suprime.
    return "ambas"


def rastrear_repo(index, *, timeout: float = 600, modo_mcp: bool = False):
    """(mapa, lenguajes que fallaron, notas, topes) del repo, para la familia de comando.

    Misma firma que `cwe22.rastrear_repo`, y el mapa tiene el mismo tipo de clave. El valor es un
    `Sumidero` en vez de un `Rastreo`, porque el veredicto no se puede decidir sin saber el CWE
    del hallazgo.
    """
    from codeindex.codeql_backend import CodeQLIndex

    if not isinstance(index, CodeQLIndex):
        return {}, set(LENGUAJE_POR_EXT.values()), [
            "el pase de comando necesita CodeQL; con tree-sitter no corre y no suprime nada"], []

    alcanza: dict[tuple[str, int], tuple[str, int]] = {}
    sin_shell: set[tuple[str, int]] = set()
    sin_argv: set[tuple[str, int]] = set()
    alcanza_det: set[tuple[str, int]] = set()
    sin_shell_det: set[tuple[str, int]] = set()
    sin_argv_det: set[tuple[str, int]] = set()
    clases: dict[tuple[str, int], str] = {}
    sumideros: set[tuple[str, int]] = set()
    topes: list[tuple[str, int, int, int, str]] = []
    notas: list[str] = []
    fallaron: set[str] = set()

    for lang in index.languages:
        if lang not in LENGUAJE_POR_EXT.values():
            continue
        filas, fallo = _filas(index, lang, timeout, modo_mcp=modo_mcp, query_nombre=QUERY)
        if fallo:
            notas.append(fallo)
            fallaron.add(lang)
            continue
        for fila in filas:
            archivo, linea, pregunta, clase, src_archivo, src_linea = fila[:6]
            clave = (archivo, int(linea))
            saltos = 1 if src_archivo == archivo else 2
            # La columna `clase` viene como "entrada|sumidero"; la de `fuera_del_tope` es un número.
            entrada, _, clase_sumidero = clase.partition("|")
            if clase_sumidero:
                clases[clave] = clase_sumidero
            if pregunta == "fuera_del_tope":
                topes.append((archivo, int(linea), int(src_linea), int(clase), src_archivo))
            elif pregunta == "sumidero":
                sumideros.add(clave)
            elif pregunta == "alcanza":
                previo = alcanza.get(clave)
                if previo is None or saltos < previo[1]:
                    alcanza[clave] = (entrada, saltos)
            elif pregunta == "sin_barrera_shell":
                sin_shell.add(clave)
            elif pregunta == "sin_barrera_argv":
                sin_argv.add(clave)
            elif pregunta == "alcanza_det":
                alcanza_det.add(clave)
            elif pregunta == "sin_barrera_shell_det":
                sin_shell_det.add(clave)
            elif pregunta == "sin_barrera_argv_det":
                sin_argv_det.add(clave)
            else:
                # Una pregunta que esta versión no conoce. El lado seguro es tratarla como flujo
                # sin neutralizar por las dos vías, que MUESTRA el hallazgo.
                sin_shell.add(clave)
                sin_argv.add(clave)

    mapa: dict[tuple[str, int], Sumidero] = {}
    for clave in (sumideros | set(alcanza) | sin_shell | sin_argv | alcanza_det
                  | sin_shell_det | sin_argv_det):
        entrada, saltos = alcanza.get(clave, (None, 1))
        mapa[clave] = Sumidero(
            clase_entrada=entrada or None,
            saltos=saltos,
            clase_sumidero=clases.get(clave, ""),
            alcanza=clave in alcanza,
            sin_barrera_shell=clave in sin_shell,
            sin_barrera_argv=clave in sin_argv,
            alcanza_det=clave in alcanza_det,
            sin_barrera_shell_det=clave in sin_shell_det,
            sin_barrera_argv_det=clave in sin_argv_det,
        )
    return mapa, fallaron, notas, topes


def detectado_sin_neutralizar(s: Sumidero, barrera: str) -> bool:
    """¿Una fuente de **detección** llega sin que la barrera del CWE la corte?"""
    return {
        "shell": s.sin_barrera_shell_det,
        "argv": s.sin_barrera_argv_det,
        "ambas": s.sin_barrera_shell_det or s.sin_barrera_argv_det,
    }[barrera]


def veredicto_de(s: Sumidero, barrera: str, *, completo: bool) -> Rastreo:
    """El `Rastreo` de un hallazgo, con la barrera que su CWE pide.

    La política de supresión es la misma que la del pase de ruta y no se afloja: suprime **sólo**
    con evidencia positiva de los dos lados —hay flujo desde una entrada externa Y la barrera que
    corresponde lo corta— y nunca con el rastreo incompleto.
    """
    cual = {"shell": "un citado de shell", "argv": "el separador `--` antes del valor",
            "ambas": "ninguna de las dos neutralizaciones"}[barrera]
    if not s.alcanza:
        if s.alcanza_det and detectado_sin_neutralizar(s, barrera):
            # Esto es la detección que el criterio vino a comprar: ninguna fuente de supresión
            # llega, pero una de detección sí, sin neutralizar. Antes esta línea salía como
            # `sin_flujo` y el motivo no decía nada; ahora dice qué la encontró.
            return Rastreo(veredicto="sin_validar", completo=completo, entrada="deteccion",
                           profundidad=s.saltos,
                           motivo="una fuente de detección —el parámetro de una tool de agente o "
                                  "un punto de entrada CLI— llega a este sumidero de comando sin "
                                  f"pasar por {cual}")
        return Rastreo(veredicto="sin_flujo", completo=completo,
                       motivo="hay un sumidero de comando en esta línea y la query no encontró "
                              "ningún flujo desde una entrada externa hasta él. No alcanza para "
                              "suprimirlo: 'no encontré' no es 'no hay'")
    sin_neutralizar = {
        "shell": s.sin_barrera_shell,
        "argv": s.sin_barrera_argv,
        "ambas": s.sin_barrera_shell or s.sin_barrera_argv,
    }[barrera]
    if sin_neutralizar:
        return Rastreo(veredicto="sin_validar", completo=completo, entrada=s.clase_entrada,
                       profundidad=s.saltos,
                       motivo=f"llega dato de una entrada externa ({s.clase_entrada}) al "
                              f"sumidero de comando ({s.clase_sumidero or 'sin clasificar'}) y no "
                              f"pasa por {cual}")
    if s.saltos > MAX_SALTOS:
        return Rastreo(veredicto="no_se_pudo", completo=False, entrada=s.clase_entrada,
                       profundidad=s.saltos,
                       motivo=f"el camino tiene {s.saltos} saltos y el tope es {MAX_SALTOS}")
    # Hasta acá el veredicto sería `validado`, que es el ÚNICO que suprime. La asimetría del
    # criterio se aplica justo antes: si una fuente de detección llega sin neutralizar a esta
    # misma línea, gana mostrar. Una fuente de detección no puede habilitar una supresión, y
    # también evita que el conjunto de supresión la tape.
    if s.alcanza_det and detectado_sin_neutralizar(s, barrera):
        return Rastreo(veredicto="sin_validar", completo=completo, entrada=s.clase_entrada,
                       profundidad=s.saltos,
                       motivo=f"{cual} corta el flujo de las fuentes que pueden suprimir, pero una "
                              "fuente de detección llega a esta línea sin neutralizar: gana "
                              "mostrar (criterio_fuentes_deteccion.md)")
    return Rastreo(veredicto="validado", completo=completo, entrada=s.clase_entrada,
                   profundidad=s.saltos,
                   motivo=f"llega dato de una entrada externa ({s.clase_entrada}) pero {cual} "
                          "corta el flujo")


def _buscar(mapa: dict[tuple[str, int], Sumidero], archivo: str, linea: int) -> Sumidero | None:
    """El sumidero de la query puede caer unas líneas al lado del hallazgo de la regla."""
    mejor, mejor_d = None, TOLERANCIA + 1
    for (a, l), s in mapa.items():
        if a == archivo and abs(l - linea) < mejor_d:
            mejor, mejor_d = s, abs(l - linea)
    return mejor


def aplicar(findings, mapa: dict[tuple[str, int], Sumidero], *, fallaron: set[str],
            topes=None) -> tuple[list, list]:
    """(se muestran, se suprimen). Un hallazgo fuera de la familia no lo toca este pase."""
    muestran, suprimen = [], []
    for f in findings:
        barrera = barrera_de(f.cwe)
        if not barrera:
            muestran.append(f)
            continue
        lang = lenguaje_de(f.file)
        s = _buscar(mapa, f.file, f.line)
        if s is None:
            if lang is None:
                r = Rastreo(veredicto="no_se_pudo", completo=False,
                            motivo=f"no hay query de rastreo de comando para el lenguaje de {f.file}")
            elif lang in fallaron:
                r = Rastreo(veredicto="no_se_pudo", completo=False,
                            motivo=f"la query de comando de {lang} no cerró: esta línea no se miró")
            else:
                r = Rastreo(veredicto="sin_sumidero", completo=False,
                            motivo="CodeQL no tiene ningún sumidero de comando en esta línea ni a "
                                   f"±{TOLERANCIA} líneas: acá no se rastreó nada. No es 'no llega "
                                   "nada de afuera', es 'no hubo nada que rastrear'")
        else:
            r = veredicto_de(s, barrera, completo=lang not in fallaron)
        tope = _tope_de(topes, f.file, f.line)
        if tope is not None:
            cuantos, nombre = tope
            r = r.model_copy(update={
                "completo": False,
                "motivo": f"la tool MCP '{nombre}' recibe {cuantos} parámetros y el modelo cubre "
                          f"hasta {TOPE_PARAMETROS_MCP}: del {TOPE_PARAMETROS_MCP + 1} en adelante "
                          f"no se rastreó, así que esto no cerró. {r.motivo}"})
        f.rastreo_completo = r.completo
        f.rastreo_motivo = r.motivo
        if r.suprime:
            f.motive = (f.motive + " · " if f.motive else "") + "rastreo: " + r.motivo
            suprimen.append(f)
        else:
            muestran.append(f)
    return muestran, suprimen
