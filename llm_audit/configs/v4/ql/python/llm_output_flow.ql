/**
 * @name llm_audit: salida de un LLM hacia un sumidero peligroso
 * @description Taint tracking desde la respuesta de openai/anthropic/ollama/langchain/llama_index/
 *              transformers hasta ejecución de código, comandos, SQL, rutas, HTTP o deserialización.
 * @kind table
 * @id secreview/python/llm-output-flow
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking
import semmle.python.Concepts

/** La respuesta de una llamada a un LLM: el resultado de create/chat/invoke/complete/query/generate/decode. */
predicate llmCall(DataFlow::CallCfgNode c) {
  exists(string m | c.getFunction().(DataFlow::AttrRead).getAttributeName() = m |
    m in ["create", "chat", "invoke", "ainvoke", "predict", "complete", "acomplete", "query", "generate",
          "decode", "batch_decode", "run"]
  )
}

module LlmOutputConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) { llmCall(n) }

  predicate isSink(DataFlow::Node n) { sinkKind(n, _) }

  /** La respuesta es un objeto: resp.choices[0].message.content sigue siendo salida del modelo. */
  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    b.(DataFlow::AttrRead).getObject() = a
    or
    b.asCfgNode().(SubscriptNode).getObject() = a.asCfgNode()
  }
}

predicate sinkKind(DataFlow::Node n, string kind) {
  n = any(CodeExecution e).getCode() and kind = "CWE-94"
  or
  n = any(SystemCommandExecution e).getCommand() and kind = "CWE-78"
  or
  n = any(SqlExecution e).getSql() and kind = "CWE-89"
  or
  n = any(FileSystemAccess e).getAPathArgument() and kind = "CWE-22"
  or
  n = any(Http::Client::Request r).getAUrlPart() and kind = "CWE-918"
  or
  n = any(Decoding d | d.mayExecuteInput()).getAnInput() and kind = "CWE-502"
}

module LlmOutputFlow = TaintTracking::Global<LlmOutputConfig>;

from DataFlow::Node src, DataFlow::Node sink, string kind
where LlmOutputFlow::flow(src, sink) and sinkKind(sink, kind)
select sink.getLocation().getFile().getRelativePath(), sink.getLocation().getStartLine(), kind,
  src.getLocation().getStartLine()
