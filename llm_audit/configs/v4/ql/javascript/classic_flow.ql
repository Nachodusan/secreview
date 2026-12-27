/**
 * @name llm_audit: flujo clásico (fuente no LLM) hacia un sumidero peligroso
 * @kind table
 * @id secreview/javascript/llm-audit-classic-flow
 */

import javascript
import semmle.javascript.security.dataflow.DomBasedXssCustomizations
import semmle.javascript.security.dataflow.ReflectedXssCustomizations
import semmle.javascript.security.dataflow.UnsafeDeserializationCustomizations

predicate sourceKind(DataFlow::Node n, string kind) {
  n instanceof RemoteFlowSource and kind = "http_param"
  or
  exists(DataFlow::ParameterNode p |
    n = p and
    p.getName()
        .regexpMatch("(?i)(path|paths|file|filename|filepath|dir|directory|root|dst|dest|src|source|url|urls|uri|" +
            "link|endpoint|resource|code|command|cmd|script|expr|template|query|serialized|key|keys|props|html|content)")
  ) and
  kind = "api_arg"
}

predicate sinkKind(DataFlow::Node n, string cwe) {
  exists(DataFlow::CallNode c | c = DataFlow::globalVarRef("eval").getACall() and n = c.getArgument(0)) and
  cwe = "CWE-94"
  or
  exists(DataFlow::NewNode c | c = DataFlow::globalVarRef("Function").getAnInstantiation() and n = c.getAnArgument()) and
  cwe = "CWE-94"
  or
  n = any(SystemCommandExecution e).getACommandArgument() and cwe = "CWE-78"
  or
  n = any(FileSystemAccess f).getAPathArgument() and cwe = "CWE-22"
  or
  n = any(ClientRequest r).getUrl() and cwe = "CWE-918"
  or
  // v4: XSS (DOM y reflejado) y deserialización insegura, con los modelos de CodeQL
  n instanceof DomBasedXss::Sink and cwe = "CWE-79"
  or
  n instanceof ReflectedXss::Sink and cwe = "CWE-79"
  or
  n instanceof UnsafeDeserialization::Sink and cwe = "CWE-502"
}

module ClassicConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { sourceKind(n, _) }

  predicate isSink(DataFlow::Node n) { sinkKind(n, _) }
}

module ClassicFlow = TaintTracking::Global<ClassicConfig>;

from DataFlow::Node src, DataFlow::Node sink, string cwe, string kind
where ClassicFlow::flow(src, sink) and sinkKind(sink, cwe) and sourceKind(src, kind)
select sink.getFile().getRelativePath(), sink.getStartLine(), cwe, src.getStartLine(), kind
