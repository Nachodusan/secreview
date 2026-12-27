/**
 * @name llm_audit: flujo clásico (fuente no LLM) hacia un sumidero peligroso
 * @description Taint global desde parámetros HTTP (RemoteFlowSource), argumentos con nombre de ruta/URL/código
 *              y configuración cargada de archivos, hasta ejecución de código, comandos, rutas, requests y deserialización.
 * @kind table
 * @id secreview/python/llm-audit-classic-flow
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.dataflow.new.RemoteFlowSources
import semmle.python.Concepts
import semmle.python.ApiGraphs
import semmle.python.security.dataflow.ReflectedXSSCustomizations

/** Tipo de fuente, con el mismo vocabulario que las reglas de Semgrep. */
predicate sourceKind(DataFlow::Node n, string kind) {
  n instanceof RemoteFlowSource and kind = "http_param"
  or
  exists(Parameter p, string name |
    n.(DataFlow::ParameterNode).getParameter() = p and
    name = p.getName() and
    name.regexpMatch("(?i)(path|paths|file|filename|filepath|file_path|dir|directory|root|local_path|dst|dest|src|" +
        "source|archive|url|urls|uri|link|endpoint|base_url|api_base|resource|image_url|code|command|cmd|script|" +
        "expr|expression|template|query|serialized|payload|module|module_name|cls_name|class_name|key|keys)")
  ) and
  kind = "api_arg"
  or
  exists(Parameter p |
    n.(DataFlow::ParameterNode).getParameter() = p and
    p.getName()
        .regexpMatch("(?i)(model|model_name|model_id|model_path|repo_id|pretrained_model_name_or_path|revision|" +
            "checkpoint|adapter_path|lora_path|weights_path)")
  ) and
  kind = "model_path"
  or
  // configuración cargada de archivos (no variables de entorno: las define el mismo operador)
  n = API::moduleImport("json").getMember("load").getACall() and kind = "config"
  or
  n = API::moduleImport("yaml").getMember(["safe_load", "load"]).getACall() and kind = "config"
}

predicate sinkKind(DataFlow::Node n, string cwe) {
  n = any(CodeExecution e).getCode() and cwe = "CWE-94"
  or
  n = any(SystemCommandExecution e).getCommand() and cwe = "CWE-78"
  or
  n = any(FileSystemAccess e).getAPathArgument() and cwe = "CWE-22"
  or
  n = any(Http::Client::Request r).getAUrlPart() and cwe = "CWE-918"
  or
  n = any(Decoding d | d.mayExecuteInput()).getAnInput() and cwe = "CWE-502"
  or
  n = any(TemplateConstruction t).getSourceArg() and cwe = "CWE-1336"
  or
  // v4: XSS reflejado con los modelos de CodeQL (respuestas HTML armadas con datos del request)
  n instanceof ReflectedXss::Sink and cwe = "CWE-79"
}

module ClassicConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { sourceKind(n, _) }

  predicate isSink(DataFlow::Node n) { sinkKind(n, _) }
}

module ClassicFlow = TaintTracking::Global<ClassicConfig>;

from DataFlow::Node src, DataFlow::Node sink, string cwe, string kind
where ClassicFlow::flow(src, sink) and sinkKind(sink, cwe) and sourceKind(src, kind)
select sink.getLocation().getFile().getRelativePath(), sink.getLocation().getStartLine(), cwe,
  src.getLocation().getStartLine(), kind
