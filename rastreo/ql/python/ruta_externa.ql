/**
 * @name rastreo: dato externo que llega a una operación de ruta (CWE-22)
 * @description Dos preguntas sobre el mismo sumidero, en una sola corrida. (1) ¿Le llega dato de
 *              una entrada externa real? (2) Si le llega, ¿pasa por una validación válida para
 *              una ruta? Las dos se contestan con taint global interprocedural; el modelo no
 *              participa.
 * @kind table
 * @id secreview/python/rastreo-ruta-externa
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import semmle.python.ApiGraphs
import semmle.python.security.dataflow.PathInjectionCustomizations
import semmle.python.essa.Essa
import semmle.python.Operations

/**
 * El interruptor de los modos, y es un predicado extensible a propósito.
 *
 * Prender un modo es pasarle un pack de extensión a la query; apagarlo es no pasárselo. Con
 * ninguno cargado este predicado está vacío y la query hace exactamente lo que hacía antes de
 * que los modos existieran — no hay un `if` en Python que decida qué rastrea CodeQL.
 * Los packs están en `rastreo/ql/modelos/`.
 *
 * El pack `base` define este predicado vacío y va SIEMPRE: un predicado extensible sin definir
 * no es un warning, hace fallar la query entera. Hay un test que lo sostiene.
 *
 * Hoy queda un solo modo (`mcp`). El otro, `libreria`, se midió y se rechazó: D-049.
 */
extensible predicate secreviewModo(string modo);

/** Nivel 1: las tools de un servidor MCP reciben entrada remota (los modelos van en MaD). */
predicate modoMcp() { secreviewModo("mcp") }

/** Tope de parámetros que el modelo de MaD del modo MCP alcanza a cubrir. */
int topeParametrosMcp() { result = 10 }

/**
 * La última línea del cuerpo de una función.
 *
 * `f.getLocation().getEndLine()` devuelve el final del `def`, no el de la función: para
 * `def f(...):` en la línea 27 da 27 aunque el cuerpo siga hasta la 40. El rango real hace
 * falta para saber qué hallazgos caen adentro.
 */
int finDeFuncion(Function f) {
  result = max(Stmt st | st = f.getAStmt() | st.getLocation().getEndLine())
}

/**
 * Una entrada externa de verdad, con su clase. Son las fuentes del modelo de amenazas de CodeQL:
 * `remote` (request HTTP), `commandargs` (CLI), `environment`, `file` (archivo parseado), etc.
 * Usar el catálogo de CodeQL y no una lista de nombres de parámetro propia es la diferencia
 * entre "el dato viene de afuera" y "el parámetro se llama `path`" — y esa confusión es la que
 * produce 49 de los 141 falsos positivos de CWE-22 sobre dev.
 *
 * Ningún modo aparece acá: las fuentes del modo MCP entran por MaD y ya son
 * `ThreatModelSource`. Hubo un nivel 2 —los parámetros de la API pública como entrada— que se
 * midió y se rechazó: suprimía hallazgos verdaderos en código vulnerable porque, al crear el
 * flujo, habilitaba el modelo de barreras de CodeQL sobre guardas que no alcanzan (D-049 y
 * `results/rastreo/modo_libreria_57.md`). El código está en `cd8a207` si alguna vez hace falta.
 */
predicate entradaExterna(DataFlow::Node n, string clase) {
  n instanceof ThreatModelSource and clase = n.(ThreatModelSource).getThreatModel()
}

/**
 * Una tool de un servidor MCP: función decorada con algo que termina en `.tool`, en un módulo
 * que importa el SDK. Se usa sólo para el chequeo del tope de parámetros; las fuentes las pone
 * MaD.
 */
predicate esToolMcp(Function f) {
  exists(Expr d, Attribute a |
    d = f.getADecorator() and
    (a = d or a = d.(Call).getFunc()) and
    a.getName() = "tool"
  ) and
  exists(ImportExpr i |
    i.getEnclosingModule() = f.getEnclosingModule() and
    i.getName().matches(["fastmcp%", "mcp.server%", "mcp.%"])
  )
}

/** Donde se usa una ruta: el mismo sumidero que usa `llm_audit/ql/python/classic_flow.ql`. */
predicate sumideroDeRuta(DataFlow::Node n) { n = any(FileSystemAccess e).getAPathArgument() }

/**
 * Reducir la ruta a un nombre. Es una de las tres neutralizaciones que la definición de CWE-22
 * acepta, y la única que se puede reconocer sin mirar una guarda: después de `basename` ya no
 * queda ruta que recorrer.
 */
predicate reduceANombre(DataFlow::Node n) {
  n = API::moduleImport("os").getMember("path").getMember("basename").getACall()
  or
  n = API::moduleImport("posixpath").getMember("basename").getACall()
  or
  n = API::moduleImport("ntpath").getMember("basename").getACall()
  or
  n = API::moduleImport("werkzeug").getMember("utils").getMember("secure_filename").getACall()
  or
  n = API::moduleImport("werkzeug").getMember("secure_filename").getACall()
  or
  exists(AttrNode a | a.getName() = "name" and n.asCfgNode() = a)
}

/**
 * Contención después de resolver, que es la otra neutralización válida — y el orden importa.
 *
 * Va como **guarda**, no como nodo del camino, y eso es la corrección de D-048. La primera
 * versión marcaba el objeto de un `.startswith(...)` como nodo limpio, y medido sobre dos repos
 * enteros había **41 y 28 nodos de barrera que no cortaban un solo flujo**: una comprobación es
 * control de flujo —en qué rama estás— y no un punto por el que el dato pasa. Marcar el receptor
 * de un test no corta nada, porque el dato sigue su camino por los otros usos de la variable.
 *
 * `relative_to` no entra: levanta excepción en vez de devolver un booleano, así que no es una
 * guarda de dos ramas. `normpath` y `abspath` tampoco: colapsan `..` léxicamente, no siguen
 * enlaces y no comprueban nada. Es la definición de `agent/specialists/path_traversal_narrow.yaml`.
 */
predicate contencionChequea(DataFlow::GuardNode g, ControlFlowNode nodo, boolean rama) {
  exists(CallNode c, string m |
    m in ["startswith", "is_relative_to"] and
    c.getFunction().(AttrNode).getName() = m and
    g = c and
    nodo = c.getFunction().(AttrNode).getObject() and
    rama = true
  )
}

/**
 * Lista blanca por expresión regular, que también es una neutralización válida de CWE-22 y
 * también va como guarda. La taxonomía del proyecto ya la tenía (`_ALLOW` en
 * `llm_audit/context.py`); el modelo de barreras no la contemplaba, y es exactamente la forma
 * del arreglo de `ghsa-hh2q-qv66-jcqg`:
 *
 *     name = os.path.normpath(request.args.get('name'))
 *     if not re.match(r'^[A-Za-z0-9_.+-]+$', name):
 *         return make_response('Invalid config name', 400)
 *
 * El `normpath` no es la barrera; la lista blanca con retorno temprano sí.
 */
predicate listaBlancaChequea(DataFlow::GuardNode g, ControlFlowNode nodo, boolean rama) {
  exists(CallNode c |
    c = API::moduleImport("re").getMember(["match", "fullmatch"]).getACall().asCfgNode() and
    g = c and
    nodo = c.getArg(1) and
    rama = true
  )
}

module ContencionBarrera = DataFlow::BarrierGuard<contencionChequea/3>;

module ListaBlancaBarrera = DataFlow::BarrierGuard<listaBlancaChequea/3>;


/**
 * Una definición que asigna un literal inmutable (`name = ''`, `x = 0`). No puede traer dato de
 * afuera, así que un camino que llega por acá nunca ensucia el merge.
 */
predicate asignaLiteral(EssaVariable v) {
  exists(AssignmentDefinition a |
    a = v.getDefinition() and a.getValue().getNode() instanceof ImmutableLiteral
  )
}

predicate algunaGuarda(DataFlow::GuardNode g, ControlFlowNode nodo) {
  contencionChequea(g, nodo, true) or listaBlancaChequea(g, nodo, true)
}

/**
 * Una variable que la guarda validó. El mecanismo es la **refinación de borde** de ESSA: después
 * de un test, ESSA crea una versión nueva de la variable por cada rama, y la de la rama buena es
 * la que sigue. Eso es lo que no veía el intento anterior: la guarda lee `n_2` y al phi entra
 * `n_3`, que es la refinación. Buscar la variable que el test lee nunca iba a encontrarla.
 *
 * No se usa `controlsBlock(ref.getSuccessor(), ...)`, y eso también fue un intento fallido: en la
 * forma con merge el bloque sucesor tiene dos predecesores —se llega por la rama buena de la
 * guarda y también por el `if` externo que no entró—, así que **ninguna guarda lo domina**. La
 * refinación ya codifica la rama, que es justo lo que hace falta; pedir dominación encima era
 * exigir una garantía que el código no da y nunca iba a cumplirse.
 */
predicate ramaLimpia(PyEdgeRefinement ref, DataFlow::GuardNode g) {
  ref.getTest() = g and ref.getSense() = true
  or
  // `if not re.match(...): return` — la rama limpia es la FALSA del test y la verdadera de la
  // guarda. Se resuelve el `not` acá y no con `controlsBlock`, por el motivo de arriba.
  exists(UnaryExprNode u |
    u = ref.getTest() and
    u.getNode().getOp() instanceof Not and
    u.getOperand() = g and
    ref.getSense() = false
  )
}

predicate validadaPorGuarda(EssaVariable v) {
  exists(PyEdgeRefinement ref, DataFlow::GuardNode g |
    ref = v.getDefinition() and
    algunaGuarda(g, ref.getInput().getAUse()) and
    ramaLimpia(ref, g)
  )
}

/**
 * La guarda que SOBREVIVE a un merge de control de flujo, que era el límite del pase.
 *
 * La forma real, y es la más común que hay:
 *
 *     name = ''                                  # otro camino: literal
 *     if 'name' in request.args:
 *         name = os.path.normpath(...)           # camino sucio
 *         if not re.match(patron, name):         # ...pero validado acá
 *             return 400
 *     open(os.path.join(BASE, name))             # la definición es un phi
 *
 * `BarrierGuard::getABarrierNode()` no llega porque exige la MISMA definición en el nodo
 * guardado y en el uso, y tras el `if` la definición es un phi.
 *
 * Exigir que la guarda **domine** el uso tampoco sirve, aunque sea lo primero que uno piensa:
 * si `'name'` no está en los args, `re.match` no corre nunca, así que el código posterior no
 * está dominado por la guarda. Eso es correcto y forzarlo sería inventar una garantía.
 *
 * Lo que de verdad hace limpio al phi es que **todas sus entradas lo estén**: cada una o la
 * validó una guarda, o asigna un literal y no puede traer nada de afuera. Con eso, cualquier
 * camino que llegue al phi trae un valor seguro, sin pedir dominación. Si **una sola** entrada
 * pudiera traer dato sin validar, el `forall` no se cumple y acá no se declara nada: el pase lo
 * reporta como `sin_validar`, que es el lado seguro.
 */
predicate limpiaTrasMerge(EssaVariable v) {
  exists(PhiFunction phi, EssaVariable validada |
    phi = v.getDefinition() and
    validada = phi.getAnInput() and
    validadaPorGuarda(validada) and
    forall(EssaVariable otra | otra = phi.getAnInput() and otra != validada |
      asignaLiteral(otra) or validadaPorGuarda(otra)
    )
  )
}

predicate guardaTrasMerge(DataFlow::Node n) {
  exists(EssaVariable v |
    (limpiaTrasMerge(v) or validadaPorGuarda(v)) and n.asCfgNode() = v.getAUse()
  )
}

/** Todo lo que neutraliza: lo que CodeQL ya modela para `path-injection`, más lo de arriba. */
predicate barrera(DataFlow::Node n) {
  n instanceof PathInjection::Sanitizer
  or
  reduceANombre(n)
  or
  n = ContencionBarrera::getABarrierNode()
  or
  n = ListaBlancaBarrera::getABarrierNode()
  or
  guardaTrasMerge(n)
}

/** (1) ¿Llega algo de afuera? Sin barreras: la pregunta es de alcance, no de validación. */
module AlcanceConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { entradaExterna(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeRuta(n) }
}

module Alcance = TaintTracking::Global<AlcanceConfig>;

/** (2) ¿Llega SIN pasar por una validación válida para una ruta? */
module SinBarreraConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { entradaExterna(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeRuta(n) }

  predicate isBarrier(DataFlow::Node n) { barrera(n) }
}

module SinBarrera = TaintTracking::Global<SinBarreraConfig>;

/**
 * Una variable de módulo asignada a un literal: `BASE = "/var/data"`.
 *
 * Se decide por la API de variables y no por ESSA. Con ESSA no andaba y el motivo importa: el uso
 * de `BASE` dentro de una función es otra `EssaVariable` que la del `BASE = ...` del módulo, así
 * que buscar la definición del uso nunca encontraba la asignación.
 *
 * Se exige **una sola** asignación en todo el módulo: si la constante se reasigna en algún lado,
 * no es una constante y no se clasifica.
 */
predicate constanteDeModulo(Expr e) {
  exists(GlobalVariable g, AssignStmt a |
    e = g.getALoad() and
    count(g.getAStore()) = 1 and
    a.getATarget() = g.getAStore() and
    a.getValue() instanceof ImmutableLiteral
  )
}

/** Las formas con las que se compone una ruta, el mismo vocabulario de `triage/atribucion.py`. */
predicate composicionDeRuta(Call c) {
  exists(Attribute a | a = c.getFunc() and
    a.getName() in ["join", "joinpath", "normpath", "abspath", "realpath", "expanduser"])
  or
  exists(Name n | n = c.getFunc() and n.getId() in ["Path", "PurePath", "PurePosixPath", "str"])
}

/**
 * **La condición positiva**: el valor de `e` está hecho SOLO de literales y constantes de módulo.
 *
 * Se decide sintácticamente, recorriendo la composición, y no por flujo. Eso es a propósito y es
 * el punto de todo esto: no depende de que el rastreo global esté completo ni de que el catálogo
 * de fuentes lo esté. Es una afirmación sobre lo que se ve escrito.
 *
 * Primero lo intenté enumerando raíces con `TaintTracking::localTaint` y no servía: el paso de un
 * argumento al resultado de `os.path.join` es un resumen GLOBAL, así que el taint local no lo
 * cruza y la única raíz que aparecía era `os.path.join` mismo. Lo descubrí probando la condición
 * sobre una ruta de puro literal, donde tenía que disparar y no disparaba.
 *
 * Lo que NO es benigno, y por lo tanto bloquea la supresión: un parámetro, el resultado de
 * cualquier llamada que no sea composición de rutas (la configuración entra acá), una lectura de
 * atributo, un subíndice, y **cualquier forma que esta función no sepa clasificar**. El `forall`
 * sobre los argumentos y el `default` de no clasificar hacen que el lado seguro sea el default.
 */
predicate soloBenigno(Expr e) {
  e instanceof ImmutableLiteral
  or
  constanteDeModulo(e)
  or
  // una composición de rutas cuyos argumentos son todos benignos
  exists(Call c |
    c = e and
    composicionDeRuta(c) and
    exists(c.getAnArg()) and
    forall(Expr a | a = c.getAnArg() | soloBenigno(a))
  )
  or
  // concatenación y f-strings: todas las partes benignas
  exists(BinaryExpr b |
    b = e and forall(Expr s | s = b.getASubExpression() | soloBenigno(s))
  )
  or
  exists(Fstring f |
    f = e and forall(Expr s | s = f.getASubExpression() | soloBenigno(s))
  )
  or
  // una variable local con UNA sola asignación, y esa asignación es benigna
  exists(EssaVariable v, AssignmentDefinition a |
    e = v.getAUse().getNode() and
    a = v.getDefinition() and
    count(EssaVariable otra | otra.getSourceVariable() = v.getSourceVariable()) = 1 and
    soloBenigno(a.getValue().getNode())
  )
}

/**
 * Todos los orígenes del argumento de ruta son benignos.
 *
 * El `exists` no es decorativo: **un `forall` sobre un conjunto vacío es verdadero**, así que sin
 * exigir que el argumento exista y se pueda clasificar, esto suprimiría todo sumidero que la
 * función no sepa leer — el error más caro posible acá.
 */
predicate todosLosOrigenesBenignos(DataFlow::Node sumidero) {
  exists(Expr e | e = sumidero.asExpr() and soloBenigno(e))
}

// Una fila por (sumidero, fuente, pregunta). El cruce lo hace Python:
/*
 *   hay "alcanza" y hay "sin_barrera"       -> el dato llega sin validar, se muestra
 *   hay "alcanza" y NO hay "sin_barrera"    -> llega pero está validado, se suprime
 *   hay "sumidero" y nada más               -> hay sumidero y no le llega nada: `sin_flujo`
 *   no hay NINGUNA fila para esa línea      -> acá no hay sumidero de ruta: `sin_sumidero`
 *   hay "fuera_del_tope" que cubre la línea -> la función se rastreó a medias: `completo=false`
 *
 * La fila "sumidero" se emite con flujo o sin flujo, y existe para separar los dos últimos
 * casos. Sin ella, "no hay ninguna fila" mezclaba tres cosas: que no llega nada, que el
 * rastreador perdió el flujo, y que en esa línea **no hay sumidero y no se rastreó nada** — y las
 * tres salían con `completo=True`. El motivo completo, en `results/rastreo/criterio_sin_sumidero.md`.
 */
from string archivo, int linea, string pregunta, string clase, string src_archivo, int src_linea
where
  // (1) y (2): alcance y barreras, que necesitan una fuente del modelo de amenazas
  exists(DataFlow::Node src, DataFlow::Node sink |
    sumideroDeRuta(sink) and
    entradaExterna(src, clase) and
    (
      Alcance::flow(src, sink) and pregunta = "alcanza"
      or
      SinBarrera::flow(src, sink) and pregunta = "sin_barrera"
    ) and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = src.getLocation().getFile().getRelativePath() and
    src_linea = src.getLocation().getStartLine()
  )
  or
  // (3) la condición positiva: no pregunta por fuentes, enumera orígenes
  exists(DataFlow::Node sink |
    sumideroDeRuta(sink) and
    todosLosOrigenesBenignos(sink) and
    pregunta = "origen_benigno" and
    clase = "" and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = "" and
    src_linea = 0
  )
  or
  // (4) el sumidero existe. Punto: sin preguntar por flujos ni por orígenes.
  //
  // Es la fila que faltaba. Las preguntas (1) a (3) solo emiten cuando encuentran algo, así que
  // un sumidero al que no le llega nada y que no se puede clasificar como benigno no emitía
  // nada — y era indistinguible de una línea donde CodeQL no tiene sumidero ninguno. Eso último
  // pasa seguido, porque las reglas marcan líneas de `os.path.join` y `os.path.join` **no** es
  // un `FileSystemAccess.getAPathArgument()`.
  exists(DataFlow::Node sink |
    sumideroDeRuta(sink) and
    pregunta = "sumidero" and
    clase = "" and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = "" and
    src_linea = 0
  )
  or
  // (5) una tool de MCP con más parámetros de los que el modelo alcanza a cubrir.
  //
  // MaD no tiene comodín para parámetros: el modelo llega hasta `Parameter[0..9]`. Una tool con
  // más tiene parámetros que NO se modelaron, y el pase no puede decir "no llega nada de
  // afuera" sobre una función que rastreó a medias. Esta fila hace que esos hallazgos salgan
  // con `completo=false` en vez de ignorarse en silencio.
  //
  // Las columnas se reusan: `linea` es donde arranca la función y `src_linea` donde termina,
  // que es el rango que el pase necesita; `clase` es cuántos parámetros tiene y `src_archivo`
  // el nombre de la función, para poder decirlo en el motivo.
  modoMcp() and
  exists(Function f |
    esToolMcp(f) and
    f.getPositionalParameterCount() > topeParametrosMcp() and
    pregunta = "fuera_del_tope" and
    clase = f.getPositionalParameterCount().toString() and
    archivo = f.getLocation().getFile().getRelativePath() and
    linea = f.getLocation().getStartLine() and
    src_archivo = f.getName() and
    src_linea = finDeFuncion(f)
  )
select archivo, linea, pregunta, clase, src_archivo, src_linea
