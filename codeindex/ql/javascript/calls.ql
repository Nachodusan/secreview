/**
 * @name secreview: llamadas
 * @kind table
 * @id secreview/javascript/calls
 */

import javascript
import common

predicate resolvedInRepo(DataFlow::InvokeNode call, string file, string qual) {
  exists(Function target |
    target = call.getACallee() and
    file = target.getFile().getRelativePath() and
    qual = qualName(target)
  )
}

from DataFlow::InvokeNode call, string callerFile, string callerQual, int line, string callee, string calleeFile, string calleeQual
where
  callerFile = call.getFile().getRelativePath() and
  line = call.getStartLine() and
  callerQual = containerQualName(call.getContainer()) and
  callee = calleeText(call) and
  (
    resolvedInRepo(call, calleeFile, calleeQual)
    or
    not resolvedInRepo(call, _, _) and calleeFile = "" and calleeQual = ""
  )
select callerFile, callerQual, line, callee, calleeFile, calleeQual
