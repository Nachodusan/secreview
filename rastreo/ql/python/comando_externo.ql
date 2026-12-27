/**
 * @name rastreo: dato externo que llega a la ejecución de un comando (CWE-78 y CWE-88)
 * @description La hermana de `ruta_externa.ql`, con el mismo protocolo de filas y el mismo
 *              vocabulario de preguntas, pero sobre sumideros de comando. Contesta tres cosas en
 *              una corrida: (1) ¿le llega dato externo?, (2) ¿le llega sin pasar por una
 *              neutralización válida?, y (3) ¿el sumidero existe? Y separa **shell** de **argv**,
 *              porque son CWE-78 y CWE-88 y el criterio exige reportarlos aparte.
 * @kind table
 * @id secreview/python/rastreo-comando-externo
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts
import semmle.python.ApiGraphs
import semmle.python.security.dataflow.CommandInjectionCustomizations
import semmle.python.objects.ObjectAPI

/**
 * El interruptor de los modos. Mismo mecanismo que `ruta_externa.ql` y mismos packs: prender un
 * modo es pasarle un pack de extensión, apagarlo es no pasárselo.
 *
 * El predicado se **redeclara** acá en vez de importarse de una librería común a propósito. La
 * query de ruta está medida y publicada, y refactorizarla para compartir código obligaría a
 * re-verificar sus números por una razón cosmética. La duplicación son cinco predicados cortos y
 * un test que comprueba que las dos digan lo mismo.
 */
extensible predicate secreviewModo(string modo);

/** Nivel 1: las tools de un servidor MCP reciben entrada remota (los modelos van en MaD). */
predicate modoMcp() { secreviewModo("mcp") }

/** Tope de parámetros que el modelo de MaD del modo MCP alcanza a cubrir. */
int topeParametrosMcp() { result = 10 }

/**
 * Las **fuentes de detección**: entradas que sirven para encontrar un bug y que **nunca** pueden
 * habilitar una supresión (`results/rastreo/criterio_fuentes_deteccion.md`).
 *
 * La asimetría es todo el diseño. D-049 midió el daño de ensanchar fuentes: al crear flujo se
 * encendió el modelo de barreras de CodeQL sobre un `startswith` que el propio advisory declaraba
 * insuficiente, y un verdadero positivo se silenció. Acá eso es imposible por construcción,
 * porque los flujos de estas fuentes salen con **preguntas propias** —`alcanza_det`,
 * `sin_barrera_*_det`— y el pase decide suprimir sólo con las preguntas viejas.
 *
 * Consecuencia práctica: el peor caso de una fuente de detección mal elegida es **ruido**, que se
 * reporta aparte. Nunca un falso negativo. Por eso la lista puede ser un poco más ancha de lo que
 * sería aceptable para una fuente que suprime.
 */
predicate modoDeteccion() { secreviewModo("deteccion") }

/** La última línea del cuerpo de una función; `getEndLine()` da el final del `def`, no del cuerpo. */
int finDeFuncion(Function f) {
  result = max(Stmt st | st = f.getAStmt() | st.getLocation().getEndLine())
}

/** Idéntico a `ruta_externa.ql`: el catálogo de CodeQL, no una lista de nombres propia. */
predicate entradaExterna(DataFlow::Node n, string clase) {
  n instanceof ThreatModelSource and clase = n.(ThreatModelSource).getThreatModel()
}


/** El nombre de un decorador, sea `@algo` o `@algo(...)`, y sea un `Name` o un `Attribute`. */
string nombreDeDecorador(Function f) {
  exists(Expr d, Expr a |
    d = f.getADecorator() and
    (a = d or a = d.(Call).getFunc())
  |
    result = a.(Attribute).getName() or result = a.(Name).getId()
  )
}

/** Un import del módulo que parezca de un framework de agentes. */
predicate importaFrameworkDeAgentes(Function f) {
  exists(ImportExpr i |
    i.getEnclosingModule() = f.getEnclosingModule() and
    i.getName().matches(["%agents%", "langchain%", "crewai%", "fastmcp%", "mcp.%", "%llama_index%"])
  )
}

/**
 * Una función expuesta a un modelo como **tool**, en cualquiera de los frameworks difundidos.
 *
 * Se reconoce por el **nombre del decorador** y no por el paquete, que es lo mismo que ya hacía
 * `esToolMcp`. El motivo es de definición, no de conveniencia: lo que convierte a un parámetro en
 * entrada externa es que **un modelo elige su valor**, y eso lo declara el decorador. Una lista de
 * módulos además fallaría con los proyectos que importan el SDK bajo su propio namespace.
 *
 * `function_tool` es el Agents SDK de OpenAI; `tool` cubre LangChain y CrewAI; `mcp.tool` ya
 * estaba modelado por MaD y entra igual por acá sin hacer daño.
 */
predicate esToolDeAgente(Function f) {
  nombreDeDecorador(f) in ["function_tool", "tool"] and
  importaFrameworkDeAgentes(f)
}

/**
 * Un punto de entrada de línea de comandos de `click` o `typer`.
 *
 * `argparse` y `sys.argv` **no están acá a propósito**: CodeQL ya los modela como `commandargs`
 * (`Stdlib.model.yml`), así que ya eran fuentes antes de este criterio y agregarlos no cambiaría
 * nada. Está declarado en el criterio.
 */
predicate esComandoCli(Function f) {
  nombreDeDecorador(f) in ["command", "option", "argument"] and
  exists(ImportExpr i |
    i.getEnclosingModule() = f.getEnclosingModule() and
    i.getName().matches(["click%", "typer%"])
  )
}

/** Los parámetros de esas funciones. El valor lo elige quien llama, que es un modelo o un humano. */
predicate fuenteDeDeteccion(DataFlow::Node n, string clase) {
  modoDeteccion() and
  exists(Function f, DataFlow::ParameterNode p |
    (esToolDeAgente(f) or esComandoCli(f)) and
    p.getParameter() = f.getAnArg() and
    p.getScope() = f and
    n = p and
    clase = "deteccion"
  )
}

/** Idéntico a `ruta_externa.ql`. Sólo para el chequeo del tope de parámetros. */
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

// ---------------------------------------------------------------------------------------------
// Los sumideros. Tres formas, y la distinción shell/argv es la que separa CWE-78 de CWE-88.
// ---------------------------------------------------------------------------------------------
/**
 * La ejecución de un comando, tal como la modela CodeQL. Cubre `subprocess.*`, `os.system`,
 * `os.popen` y lo que los modelos agreguen.
 */
predicate ejecucionDeComando(DataFlow::Node n) {
  n = any(SystemCommandExecution e).getCommand()
}

/**
 * ¿Esta ejecución interpreta un shell?
 *
 * Es la distinción que decide la clase. Con shell, los metacaracteres funcionan y es CWE-78. Sin
 * shell, el único agujero posible es que el valor se vuelva **opción** del programa, que es
 * CWE-88. Dos agujeros distintos con la misma forma de código, y el criterio prohíbe mezclarlos.
 *
 * `shell=True` explícito, `os.system` y `os.popen` siempre usan shell. Lo que no se puede decidir
 * se trata como argv, que es la lectura conservadora: no le atribuye a CWE-78 un acierto que no
 * le corresponde.
 */
predicate usaShell(SystemCommandExecution e) {
  exists(DataFlow::Node arg |
    arg = e.(API::CallNode).getKeywordParameter("shell").asSink() and
    arg.asExpr().(ImmutableLiteral).booleanValue() = true
  )
  or
  exists(string nombre |
    e.(API::CallNode) = API::moduleImport("os").getMember(nombre).getACall() and
    nombre in ["system", "popen"]
  )
}

/**
 * Un **wrapper propio** del proyecto: una función cuyo parámetro `i` termina, por dentro, en la
 * ejecución de un comando.
 *
 * Es la capacidad que motivó clonar los repos enteros. El sumidero que la etiqueta espera no es
 * `subprocess`: es la línea donde el código **llama** a `run_command`, dos saltos antes. Con el
 * repo entero la definición existe, y esto da el salto.
 *
 * La resolución de la llamada la hace CodeQL (`FunctionValue`), no el nombre: una función que se
 * *llama* `run_command` en otro módulo no cuenta.
 */
module WrapperConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { n instanceof DataFlow::ParameterNode }

  predicate isSink(DataFlow::Node n) { ejecucionDeComando(n) }
}

module Wrapper = TaintTracking::Global<WrapperConfig>;

predicate wrapperDeComando(Function f, int i) {
  exists(DataFlow::ParameterNode p |
    p.getParameter() = f.getArg(i) and
    p.getScope() = f and
    Wrapper::flow(p, _)
  )
}

/** El argumento `i` de una llamada a un wrapper. La ubicación de la fila es esta línea. */
predicate sumideroWrapper(DataFlow::Node n) {
  exists(Call c, Function f, int i, FunctionValue fv |
    fv.getACall().getNode() = c and
    fv.getScope() = f and
    wrapperDeComando(f, i) and
    n.asExpr() = c.getArg(i)
  )
}

/**
 * Los elementos de argv que NO son el programa. Éste es el sumidero propio de CWE-88, y hace
 * falta porque **el modelo de CodeQL no lo tiene, a propósito**.
 *
 * `Stdlib.qll` lo dice en un comentario: *"first element is the command to run, so if we're able
 * to, we only mark the first element as the command (and not the arguments to the command)"*. Para
 * inyección de shell eso es correcto: lo que importa es qué programa se ejecuta. Pero la inyección
 * de argumentos vive **exactamente** en los elementos que ese modelo descarta, así que sin este
 * predicado la clase es invisible por construcción. El propio archivo tiene el pendiente anotado:
 * `// TODO: Handle using args=["sh", "-c", <user-input>]`.
 *
 * Se descubrió midiendo: `subprocess.run(["git", "diff", ref])` —la forma del caso de awslabs— no
 * recibía flujo, mientras que la variante con el argv en una variable sí, porque ahí el sumidero
 * es la variable entera.
 */
predicate sumideroArgvElemento(DataFlow::Node n) {
  exists(SystemCommandExecution e, SequenceNode seq, int i |
    e.getCommand().asCfgNode() = seq.getElement(0) and
    i > 0 and
    n.asCfgNode() = seq.getElement(i)
  )
}

/** Todos los sumideros de comando: la ejecución directa y la llamada al wrapper. */
predicate sumideroDeComando(DataFlow::Node n) {
  ejecucionDeComando(n) or sumideroWrapper(n) or sumideroArgvElemento(n)
}

// ---------------------------------------------------------------------------------------------
// Las neutralizaciones. Sólo de biblioteca o estructurales: nada reconocido por el nombre.
// ---------------------------------------------------------------------------------------------
/**
 * `shlex.quote` y `shlex.join`, que son canónicas, correctas y verificables.
 *
 * **Sólo valen para CWE-78.** `shlex.quote("-rf")` devuelve `-rf`: es seguro para el shell y no
 * es seguro como argumento. Acreditarlo para CWE-88 sería comprar un par que no existe, y está
 * prohibido por el criterio.
 */
predicate citadoDeShell(DataFlow::Node n) {
  exists(string nombre |
    n = API::moduleImport("shlex").getMember(nombre).getACall() and
    nombre in ["quote", "join"]
  )
}

/**
 * El separador `--` colocado **antes** del valor, dentro de la misma lista literal.
 *
 * Es la única neutralización de CWE-88 que se ve en la línea. Y hay que decir lo que la medición
 * ya mostró: **ninguno de los arreglos reales de esta clase la usa** — los tres validan a mano—,
 * así que esto no va a completar pares hoy. Entra igual porque es la única reconocible sin
 * heurísticas de nombres, y porque un arreglo futuro que la use tiene que ser reconocido.
 *
 * Sólo cubre la lista literal. Cuando el argv se arma con varios `.extend`, el orden de los
 * elementos no es visible y el valor sale como `sin_barrera`, que es la lectura conservadora.
 */
predicate separadorAntes(DataFlow::Node n) {
  exists(List l, int iValor, int iSep |
    l.getElt(iValor) = n.asExpr() and
    l.getElt(iSep).(StringLiteral).getText() = "--" and
    iSep < iValor
  )
}

/** Lo que neutraliza para shell (CWE-78): lo que CodeQL ya modela, más `shlex`. */
predicate barreraShell(DataFlow::Node n) {
  n instanceof CommandInjection::Sanitizer or citadoDeShell(n)
}

/** Lo que neutraliza para argv (CWE-88): sólo el separador. NO `shlex.quote`. */
predicate barreraArgv(DataFlow::Node n) { separadorAntes(n) }

// ---------------------------------------------------------------------------------------------
// Las dos preguntas, cada una en su configuración.
// ---------------------------------------------------------------------------------------------
/**
 * Un elemento tocado hace tocada a la lista que lo contiene.
 *
 * Hace falta y se descubrió midiendo: sin este paso, `subprocess.run(["git", "diff", ref])` —la
 * forma más común y la del caso de awslabs— **no recibía el flujo**, mientras que la variante
 * incremental (`partes.extend([...])`) sí, porque ahí la lista ya era una colección tocada. El
 * taint por defecto no entra de un elemento al literal que lo contiene.
 *
 * Es sólido para lo que se mide: un argv que contiene un elemento tocado es un argv tocado. Y es
 * compatible con la barrera del separador, porque la barrera marca el **elemento**: si el
 * elemento está neutralizado, el paso no propaga nada.
 */
predicate elementoHaciaLista(DataFlow::Node a, DataFlow::Node b) {
  exists(List l | l.getAnElt() = a.asExpr() and l = b.asExpr())
  or
  exists(Tuple x | x.getAnElt() = a.asExpr() and x = b.asExpr())
}

/** (1) ¿Llega algo de afuera? Sin barreras: la pregunta es de alcance, no de validación. */
module AlcanceConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { entradaExterna(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module Alcance = TaintTracking::Global<AlcanceConfig>;

/** (2a) ¿Llega sin pasar por una neutralización válida para un **shell**? */
module SinBarreraShellConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { entradaExterna(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isBarrier(DataFlow::Node n) { barreraShell(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module SinBarreraShell = TaintTracking::Global<SinBarreraShellConfig>;

/** (2b) ¿Llega sin pasar por el separador, que es lo único que neutraliza un **argumento**? */
module SinBarreraArgvConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { entradaExterna(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isBarrier(DataFlow::Node n) { barreraArgv(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module SinBarreraArgv = TaintTracking::Global<SinBarreraArgvConfig>;


// --- los mismos flujos, con las fuentes de detección. Preguntas propias: no se mezclan. -------
/** (1d) ¿Llega algo desde una fuente de detección? */
module AlcanceDetConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { fuenteDeDeteccion(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module AlcanceDet = TaintTracking::Global<AlcanceDetConfig>;

/** (2ad) Sin citado de shell, desde una fuente de detección. */
module SinBarreraShellDetConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { fuenteDeDeteccion(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isBarrier(DataFlow::Node n) { barreraShell(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module SinBarreraShellDet = TaintTracking::Global<SinBarreraShellDetConfig>;

/** (2bd) Sin separador, desde una fuente de detección. */
module SinBarreraArgvDetConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { fuenteDeDeteccion(n, _) }

  predicate isSink(DataFlow::Node n) { sumideroDeComando(n) }

  predicate isBarrier(DataFlow::Node n) { barreraArgv(n) }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    elementoHaciaLista(a, b)
  }
}

module SinBarreraArgvDet = TaintTracking::Global<SinBarreraArgvDetConfig>;

/**
 * La clase del sumidero, para que Python pueda separar CWE-78 de CWE-88 sin adivinar.
 *
 * `shell` cuando la ejecución interpreta un shell; `argv` cuando no. Un wrapper hereda la clase
 * de la ejecución a la que llega: si por dentro usa `shell=True`, el riesgo en la línea que lo
 * llama es de shell.
 */
string claseDeSumidero(DataFlow::Node n) {
  if
    exists(SystemCommandExecution e |
      usaShell(e) and
      (
        n = e.getCommand()
        or
        sumideroWrapper(n) and Wrapper::flow(_, e.getCommand())
      )
    )
  then result = "shell"
  else result = "argv"
}

// Una fila por (sumidero, fuente, pregunta). El cruce lo hace Python, igual que en la query de
// ruta. El vocabulario de preguntas es el mismo, con el sufijo de clase donde hace falta:
//
//   alcanza                  -> le llega dato externo
//   sin_barrera_shell        -> llega sin citado de shell  (CWE-78)
//   sin_barrera_argv         -> llega sin separador `--`   (CWE-88)
//   sumidero                 -> el sumidero existe, con flujo o sin flujo
//   fuera_del_tope           -> la tool tiene más parámetros de los que el modelo cubre
from string archivo, int linea, string pregunta, string clase, string src_archivo, int src_linea
where
  exists(DataFlow::Node src, DataFlow::Node sink, string claseFuente |
    sumideroDeComando(sink) and
    entradaExterna(src, claseFuente) and
    (
      Alcance::flow(src, sink) and pregunta = "alcanza"
      or
      SinBarreraShell::flow(src, sink) and pregunta = "sin_barrera_shell"
      or
      SinBarreraArgv::flow(src, sink) and pregunta = "sin_barrera_argv"
    ) and
    clase = claseFuente + "|" + claseDeSumidero(sink) and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = src.getLocation().getFile().getRelativePath() and
    src_linea = src.getLocation().getStartLine()
  )
  or
  // Lo mismo, desde las fuentes de DETECCIÓN, con preguntas propias. Que estén separadas es lo
  // que impide que una fuente nueva habilite una supresión: el pase decide suprimir mirando sólo
  // las preguntas sin sufijo.
  exists(DataFlow::Node src, DataFlow::Node sink |
    sumideroDeComando(sink) and
    fuenteDeDeteccion(src, _) and
    (
      AlcanceDet::flow(src, sink) and pregunta = "alcanza_det"
      or
      SinBarreraShellDet::flow(src, sink) and pregunta = "sin_barrera_shell_det"
      or
      SinBarreraArgvDet::flow(src, sink) and pregunta = "sin_barrera_argv_det"
    ) and
    clase = "deteccion|" + claseDeSumidero(sink) and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = src.getLocation().getFile().getRelativePath() and
    src_linea = src.getLocation().getStartLine()
  )
  or
  // El sumidero existe. Punto. Es la fila que separa "no le llega nada" de "acá no hay sumidero
  // de comando", que sin ella salían iguales. Mismo motivo que en la query de ruta.
  exists(DataFlow::Node sink |
    sumideroDeComando(sink) and
    pregunta = "sumidero" and
    clase = "|" + claseDeSumidero(sink) and
    archivo = sink.getLocation().getFile().getRelativePath() and
    linea = sink.getLocation().getStartLine() and
    src_archivo = "" and
    src_linea = 0
  )
  or
  // Una tool de MCP con más parámetros de los que el modelo alcanza a cubrir: los hallazgos de
  // ese rango salen con `completo=false` en vez de ignorarse en silencio.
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
