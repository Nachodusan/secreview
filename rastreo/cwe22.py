"""El pase: para cada hallazgo de ruta, de dónde viene el dato y si pasa por una validación.

Qué hace, en una línea: corre una query de taint de CodeQL por repo y por lenguaje, cruza sus
resultados con los hallazgos que ya produjeron las reglas, y **suprime solo los que tienen
evidencia positiva de estar validados**.

Tres decisiones que vale leer antes de tocar esto:

1. **Una corrida de la query por repo, no una consulta por hallazgo.** `trace_dataflow` del
   índice cuesta 4-40 s por consulta porque levanta una JVM nueva cada vez
   (`codeindex/README.md`). Una query de tabla contesta por todos los sumideros del repo de una.

2. **El pase corre DESPUÉS del triaje**, como filtro final. Así una sola corrida de un conjunto
   congelado da los dos brazos de la comparación —prendido es apagado menos lo suprimido— y no
   hay que reservar dos cupos como hizo `holdout2`. Está argumentado en
   `corpus/ruta2/criterio.md`. El precio es que no ahorra llamadas al modelo.

3. **El modelo no participa.** Esto ya se intentó por el otro lado: `path_guard_evidence` en
   `llm_audit/context.py` le mostraba al modelo la evidencia de guardas y **los falsos positivos
   en mitades corregidas subieron de 27 % a 55 %** (14 veredictos dados vuelta a VULNERABLE en
   código ya arreglado). Acá la decisión es de código y determinista.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from rastreo.models import Rastreo
from scoring.cwe import same_family

AQUI = Path(__file__).resolve().parent
QL_DIR = AQUI / "ql"
MODELOS_DIR = QL_DIR / "modelos"

# Packs de extensión. Prender un modo es pasarle un pack a la query; apagarlo es no pasárselo.
# `base` va siempre y define `secreviewModo` vacío, para que la query no tire el warning de
# predicado extensible sin definir. Ver `rastreo/ql/modelos/README.md`.
PACK_BASE = "secreview/rastreo-modelos-base"
PACK_MCP = "secreview/rastreo-modelos-mcp"
# Las fuentes de DETECCIÓN del pase de comando. Van en su propio pack para que la corrida sin él
# sea idéntica a la medida, que es lo que hace verificable la condición dura 2 de
# `results/rastreo/criterio_fuentes_deteccion.md`.
PACK_DETECCION = "secreview/rastreo-modelos-deteccion"

# El tope de parámetros que el modelo de MaD del modo MCP cubre (`Parameter[0..9]`). Tiene que
# coincidir con `topeParametrosMcp()` en la query, y hay un test que lo comprueba: si se mueve
# uno solo de los dos, el motivo que le decimos al usuario pasa a ser mentira.
TOPE_PARAMETROS_MCP = 10

# La familia de ruta, la misma de `triage/atribucion.py`. El pase no toca nada que no sea esto.
FAMILIA_RUTA = "CWE-22"

# Tope de saltos del camino. Precedentes del proyecto: `depth = 2` en `agent/run.py` para el
# grafo de llamadas y `MAX_ATRAS = 25` líneas en `triage/atribucion.py`. Un flujo más largo NO se
# descarta: se reporta con `completo=False`, que es lo que pide el criterio.
MAX_SALTOS = 3

# Tolerancia al cruzar la línea del hallazgo con la del sumidero de la query: la misma que usa
# el scorer del proyecto para decidir si un hallazgo pegó.
TOLERANCIA = 3

# Qué lenguaje rastrea cada extensión. Solo Python, y es el alcance declarado del pase.
#
# Esto existe porque la completitud es POR LENGUAJE y no por repo, y confundirlas fue un bug que
# hacía al pase inerte en cualquier repo políglota. whoogle-search tiene archivos JavaScript, así
# que `index.languages` traía javascript, no hay query de rastreo para javascript, y eso marcaba
# el rastreo del repo entero como incompleto — con lo cual nada se suprimía nunca, ni los
# hallazgos de Python que sí se habían rastreado bien. Un repo con un solo `.js` alcanzaba para
# apagar el pase en silencio.
LENGUAJE_POR_EXT = {".py": "python"}


def lenguaje_de(archivo: str) -> str | None:
    for ext, lang in LENGUAJE_POR_EXT.items():
        if archivo.endswith(ext):
            return lang
    return None


def packs_de(modo_mcp: bool, modo_deteccion: bool = False) -> list[str]:
    """Los argumentos `--model-packs` de una corrida. `base` siempre; los modos, si se piden."""
    packs = [PACK_BASE]
    if modo_mcp:
        packs.append(PACK_MCP)
    if modo_deteccion:
        packs.append(PACK_DETECCION)
    # el flag se repite, uno por pack: con coma o con varargs el CLI de CodeQL lo rechaza
    return [f"--model-packs={p}" for p in packs]


def _filas(index, lang: str, timeout: float, *, modo_mcp: bool = False,
           query_nombre: str = "ruta_externa.ql") -> tuple[list[tuple], str]:
    """Corre la query sobre la base que ya construyó el índice. (filas, motivo del fallo).

    `query_nombre` existe para que `rastreo/comando.py` reúse esta corrida con su propia query:
    las dos tienen el mismo protocolo de filas y los mismos packs. El default deja la corrida de
    CWE-22 idéntica a como estaba, que es la que está medida.
    """
    from codeindex.codeql_backend import _run, _tail

    query = QL_DIR / lang / query_nombre
    if not query.exists():
        return [], f"no hay query de rastreo {query_nombre} para {lang}"
    with tempfile.TemporaryDirectory(prefix="rastreo-ql-") as tmp:
        bqrs = Path(tmp) / "out.bqrs"
        p = _run([index.codeql, "query", "run", f"--database={index.db_path(lang)}",
                  f"--output={bqrs}", f"--ram={index.ram_mb}", f"--threads={index.threads}",
                  f"--additional-packs={MODELOS_DIR}",
                  *packs_de(modo_mcp),
                  str(query)], timeout)
        if p.returncode != 0 or not bqrs.exists():
            return [], f"la query de rastreo de {lang} falló: {'timeout' if p.timed_out else _tail(p.stderr, 3)}"
        d = _run([index.codeql, "bqrs", "decode", "--format=json", "--result-set=#select", str(bqrs)], 300)
        if d.returncode != 0:
            return [], f"no se pudo leer el resultado de la query de {lang}"
        return json.loads(d.stdout).get("tuples", []), ""


def rastrear_repo(index, *, timeout: float = 600, modo_mcp: bool = False):
    """(mapa, lenguajes que fallaron, notas, topes) del repo.

    - `mapa`: {(archivo, línea) -> Rastreo}, con una entrada por cada sumidero de ruta.
    - `fallaron`: los lenguajes cuyo rastreo NO cerró. Va aparte porque la completitud es por
      lenguaje: que no haya query para JavaScript no dice nada sobre lo que se rastreó en Python.
    - `topes`: las tools de MCP con más parámetros de los que el modelo cubre, como
      (archivo, desde, hasta, cuántos, nombre). Los hallazgos que caen en ese rango se rastrearon
      a medias y salen con `completo=False`.

    Los dos modos nacen apagados. Con los dos en False la query corre exactamente como corría
    antes de que existieran: el predicado `secreviewModo` queda vacío y no hay fuente nueva.
    """
    from codeindex.codeql_backend import CodeQLIndex

    if not isinstance(index, CodeQLIndex):
        return {}, set(LENGUAJE_POR_EXT.values()), [
            "el pase de rastreo necesita CodeQL; con tree-sitter no corre y no suprime nada"], []

    alcanza: dict[tuple[str, int], tuple[str, int]] = {}   # sumidero -> (clase de entrada, saltos)
    sin_barrera: set[tuple[str, int]] = set()
    benignos: set[tuple[str, int]] = set()
    # TODOS los sumideros de ruta del repo, con flujo o sin flujo. Es lo que hace que "no está en
    # el mapa" signifique una sola cosa; ver `results/rastreo/criterio_sin_sumidero.md`.
    sumideros: set[tuple[str, int]] = set()
    topes: list[tuple[str, int, int, int, str]] = []
    notas: list[str] = []
    fallaron: set[str] = set()

    for lang in index.languages:
        if lang not in LENGUAJE_POR_EXT.values():
            # No es un fallo: es un lenguaje fuera del alcance declarado del pase. Sus archivos
            # quedan con `completo=False` por extensión, no por este camino.
            continue
        filas, fallo = _filas(index, lang, timeout, modo_mcp=modo_mcp)
        if fallo:
            notas.append(fallo)
            fallaron.add(lang)
            continue
        for fila in filas:
            archivo, linea, pregunta, clase, src_archivo, src_linea = fila[:6]
            clave = (archivo, int(linea))
            # "saltos" se aproxima por archivos distintos entre fuente y sumidero; el camino
            # exacto lo daría un @kind path-problem, que cuesta una corrida aparte. Queda
            # declarado: con 0 o 1 el tope no se puede exceder, así que nunca apaga de más.
            saltos = 1 if src_archivo == archivo else 2
            if pregunta == "fuera_del_tope":
                # `linea` es donde arranca la función y `src_linea` donde termina; `clase` es
                # cuántos parámetros tiene y `src_archivo` su nombre.
                topes.append((archivo, int(linea), int(src_linea), int(clase), src_archivo))
            elif pregunta == "sumidero":
                sumideros.add(clave)
            elif pregunta == "origen_benigno":
                benignos.add(clave)
            elif pregunta == "alcanza":
                previo = alcanza.get(clave)
                if previo is None or saltos < previo[1]:
                    alcanza[clave] = (clase, saltos)
            else:
                # "sin_barrera", y cualquier pregunta que esta versión no conozca: el lado seguro
                # es tratarla como flujo sin validar, que MUESTRA el hallazgo.
                sin_barrera.add(clave)

    out: dict[tuple[str, int], Rastreo] = {}
    # La condición positiva va primero: si todos los orígenes están escritos ahí y son benignos,
    # la pregunta por el alcance ya no cambia nada. Y si además alcanzara, hay una contradicción
    # que conviene no esconder: gana `sin_validar`, que es el lado seguro.
    for clave in benignos:
        if clave in sin_barrera:
            continue
        out[clave] = Rastreo(veredicto="origen_benigno",
                             completo=lenguaje_de(clave[0]) not in fallaron,
                             motivo="todos los orígenes del argumento de ruta son literales o "
                                    "constantes de módulo: no hay dato externo que pueda entrar")
    for clave, (clase, saltos) in alcanza.items():
        if clave in out:
            continue
        completo = lenguaje_de(clave[0]) not in fallaron
        if clave in sin_barrera:
            out[clave] = Rastreo(veredicto="sin_validar", completo=completo, entrada=clase,
                                 profundidad=saltos,
                                 motivo=f"llega dato de una entrada externa ({clase}) y no pasa por "
                                        "ninguna validación válida para una ruta")
        elif saltos > MAX_SALTOS:
            out[clave] = Rastreo(veredicto="no_se_pudo", completo=False, entrada=clase, profundidad=saltos,
                                 motivo=f"el camino tiene {saltos} saltos y el tope es {MAX_SALTOS}")
        else:
            out[clave] = Rastreo(veredicto="validado", completo=completo, entrada=clase,
                                 profundidad=saltos,
                                 motivo=f"llega dato de una entrada externa ({clase}) pero una "
                                        "validación válida para una ruta corta el flujo")

    # Último: el sumidero que existe y no apareció en ninguna de las preguntas. La query lo miró
    # y no encontró nada que le llegue de afuera. Esta entrada TIENE que estar en el mapa, porque
    # es la única forma de que la ausencia del mapa signifique "acá no hay sumidero" y no tres
    # cosas a la vez. Lo que es `sin_flujo` se decide acá, con el sumidero a la vista.
    for clave in sumideros:
        if clave in out:
            continue
        if clave in sin_barrera:
            # Contradicción: hay flujo sin barrera pero no hay flujo de alcance, y el segundo
            # contiene al primero. No debería poder pasar; si pasa, no se interpreta.
            out[clave] = Rastreo(veredicto="no_se_pudo", completo=False,
                                 motivo="la query reporta un flujo sin barrera pero ningún flujo "
                                        "de alcance, que lo contiene: no se interpreta")
            continue
        out[clave] = Rastreo(veredicto="sin_flujo",
                             completo=lenguaje_de(clave[0]) not in fallaron,
                             motivo="hay un sumidero de ruta en esta línea y la query no encontró "
                                    "ningún flujo desde una entrada externa hasta él. No alcanza "
                                    "para suprimirlo: 'no encontré' no es 'no hay'")
    return out, fallaron, notas, topes


def _buscar(mapa: dict[tuple[str, int], Rastreo], archivo: str, linea: int) -> Rastreo | None:
    """El sumidero de la query puede caer unas líneas al lado del hallazgo de la regla."""
    mejor, mejor_d = None, TOLERANCIA + 1
    for (a, l), r in mapa.items():
        if a == archivo and abs(l - linea) < mejor_d:
            mejor, mejor_d = r, abs(l - linea)
    return mejor


def _tope_de(topes, archivo: str, linea: int) -> tuple[int, str] | None:
    """Si la línea cae dentro de una tool con más parámetros que el tope, cuántos y cuál."""
    for a, desde, hasta, cuantos, nombre in topes or ():
        if a == archivo and desde <= linea <= hasta:
            return cuantos, nombre
    return None


def aplicar(findings, mapa: dict[tuple[str, int], Rastreo], *, fallaron: set[str],
            usos: dict[tuple[str, int], int] | None = None, topes=None):
    """Anota cada hallazgo de ruta con su rastreo y devuelve (se muestran, se suprimen).

    Un hallazgo que no es de la familia de ruta pasa de largo sin tocarse: el alcance declarado
    del pase es CWE-22, y ensancharlo sin medirlo sería exactamente lo que el criterio prohíbe.

    `usos` mapea la línea que se REPORTA —donde se arma la ruta— a la línea donde la ruta se
    USA, para los hallazgos que `mover_a_la_composicion` movió. Existe porque las reglas marcan
    la composición y CodeQL pone su sumidero en el uso, así que preguntar por la línea reportada
    era preguntar por un lugar donde CodeQL no tiene nada. La línea que ve el usuario no cambia:
    cambia por cuál se le pregunta a CodeQL. Ver `results/rastreo/criterio_linea_de_uso.md`.

    `topes` son las tools de MCP con más parámetros de los que el modelo de MaD cubre. Un
    hallazgo adentro de una de ellas sale con `completo=False` **pase lo que pase con el resto
    del rastreo**: el modelo miró los primeros `TOPE_PARAMETROS_MCP` parámetros y los demás no,
    así que "no llega nada de afuera" no es una afirmación que se pueda hacer ahí. Es la misma
    regla de siempre: lo que no se pudo mirar no sale con la etiqueta de lo que se miró.
    """
    usos = usos or {}
    muestran, suprimen = [], []
    for f in findings:
        if not same_family(f.cwe, FAMILIA_RUTA):
            muestran.append(f)
            continue
        r = _buscar(mapa, f.file, f.line)
        if r is None:
            # Segunda opción, y sólo segunda: la línea donde la ruta se usa. Si la composición
            # ya tenía sumidero, el veredicto es el de siempre y esto no corre.
            uso = usos.get((f.file, f.line))
            if uso is not None and (r_uso := _buscar(mapa, f.file, uso)) is not None:
                r = r_uso.model_copy(update={
                    "motivo": f"(preguntado en la línea {uso}, donde la ruta se usa, que es "
                              f"donde CodeQL pone el sumidero) {r_uso.motivo}"})
        if r is None:
            # Nada en el mapa para esta línea. Antes esto era un solo `sin_flujo` con
            # `completo=True`, y mezclaba tres estados distintos; ahora el mapa trae un sumidero
            # por cada sumidero, así que la ausencia se puede repartir honestamente.
            lang = lenguaje_de(f.file)
            if lang is None:
                r = Rastreo(veredicto="no_se_pudo", completo=False,
                            motivo=f"no hay query de rastreo para el lenguaje de {f.file}")
            elif lang in fallaron:
                r = Rastreo(veredicto="no_se_pudo", completo=False,
                            motivo=f"la query de rastreo de {lang} no cerró: esta línea no se miró")
            else:
                r = Rastreo(veredicto="sin_sumidero", completo=False,
                            motivo="CodeQL no tiene ningún sumidero de ruta en esta línea ni a "
                                   f"±{TOLERANCIA} líneas: acá no se rastreó nada. No es 'no llega "
                                   "nada de afuera', es 'no hubo nada que rastrear'")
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
