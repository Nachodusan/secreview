/**
 * @name llm_audit: salida de un LLM hacia un sumidero peligroso
 * @kind table
 * @id secreview/javascript/llm-output-flow
 */

import javascript

/** La respuesta de una llamada a un LLM (openai, anthropic, ollama, langchain, llama_index, ai-sdk). */
predicate llmCall(DataFlow::Node n) {
  exists(DataFlow::MethodCallNode c | n = c |
    c.getMethodName() in ["create", "chat", "invoke", "call", "complete", "query", "generate"]
  )
  or
  exists(DataFlow::CallNode c | n = c | c.getCalleeName() in ["generateText", "streamText"])
}

predicate sinkKind(DataFlow::Node n, string kind) {
  exists(DataFlow::CallNode c | c = DataFlow::globalVarRef("eval").getACall() and n = c.getArgument(0)) and
  kind = "CWE-94"
  or
  exists(DataFlow::NewNode c | c = DataFlow::globalVarRef("Function").getAnInstantiation() and n = c.getAnArgument()) and
  kind = "CWE-94"
  or
  n = any(SystemCommandExecution e).getACommandArgument() and kind = "CWE-78"
  or
  n = any(DatabaseAccess d).getAQueryArgument() and kind = "CWE-89"
  or
  n = any(FileSystemAccess f).getAPathArgument() and kind = "CWE-22"
  or
  n = any(ClientRequest r).getUrl() and kind = "CWE-918"
  or
  // res.send/write/end interpretan HTML; res.json no (Content-Type application/json)
  exists(Http::ResponseSendArgument a, DataFlow::MethodCallNode m |
    n = a and m.getAnArgument() = a and m.getMethodName() in ["send", "write", "end"]
  ) and
  kind = "CWE-79"
  or
  exists(DOM::AttributeDefinition d | d.getName() = ["innerHTML", "outerHTML"] and n = d.getValueNode()) and
  kind = "CWE-79"
}

module LlmOutputConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { llmCall(n) }

  predicate isSink(DataFlow::Node n) { sinkKind(n, _) }
}

module LlmOutputFlow = TaintTracking::Global<LlmOutputConfig>;

from DataFlow::Node src, DataFlow::Node sink, string kind
where LlmOutputFlow::flow(src, sink) and sinkKind(sink, kind)
select sink.getFile().getRelativePath(), sink.getStartLine(), kind, src.getStartLine()
