/**
 * @name secreview: llamadas
 * @description Cada llamada con su función contenedora y, si CodeQL la resuelve, su destino dentro del repo.
 * @kind table
 * @id secreview/python/calls
 */

import python
import common
import semmle.python.dataflow.new.internal.DataFlowDispatch as Dispatch

predicate resolvedInRepo(CallNode call, string file, string qual) {
  exists(Function target |
    Dispatch::resolveCall(call, target, _) and
    file = target.getLocation().getFile().getRelativePath() and
    qual = target.getQualifiedName()
  )
}

from CallNode call, string callerFile, string callerQual, int line, string callee, string calleeFile, string calleeQual
where
  callerFile = call.getLocation().getFile().getRelativePath() and
  line = call.getLocation().getStartLine() and
  callerQual = scopeQualName(call.getScope()) and
  callee = dottedName(call.getFunction().getNode()) and
  (
    resolvedInRepo(call, calleeFile, calleeQual)
    or
    not resolvedInRepo(call, _, _) and calleeFile = "" and calleeQual = ""
  )
select callerFile, callerQual, line, callee, calleeFile, calleeQual
