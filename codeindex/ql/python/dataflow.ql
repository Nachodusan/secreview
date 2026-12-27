/**
 * @name secreview: camino de flujo entre dos nodos
 * @description Taint tracking desde los nodos de origen hasta los de destino que se pasan como predicados externos.
 * @kind path-problem
 * @problem.severity recommendation
 * @id secreview/python/trace
 */

import python
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

external predicate fromLine(string file, int line);

external predicate toLine(string file, int line);

external predicate fromFunction(string file, string qualname);

external predicate toFunction(string file, string qualname);

predicate onLine(DataFlow::Node n, string file, int line) {
  n.getLocation().getFile().getRelativePath() = file and
  n.getLocation().getStartLine() = line
}

predicate paramOf(DataFlow::Node n, string file, string qualname) {
  exists(Function f |
    n instanceof DataFlow::ParameterNode and
    n.getScope() = f and
    f.getQualifiedName() = qualname and
    f.getLocation().getFile().getRelativePath() = file
  )
}

module TraceConfig implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    exists(string f, int l | fromLine(f, l) and onLine(n, f, l))
    or
    exists(string f, string q | fromFunction(f, q) and paramOf(n, f, q))
  }

  predicate isSink(DataFlow::Node n) {
    exists(string f, int l | toLine(f, l) and onLine(n, f, l))
    or
    exists(string f, string q | toFunction(f, q) and paramOf(n, f, q))
  }
}

module Trace = TaintTracking::Global<TraceConfig>;

import Trace::PathGraph

from Trace::PathNode source, Trace::PathNode sink
where Trace::flowPath(source, sink)
select sink.getNode(), source, sink, "flujo desde $@", source.getNode(), source.getNode().toString()
