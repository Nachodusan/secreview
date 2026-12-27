/**
 * @name secreview: funciones con posibles llamadores indirectos
 * @kind table
 * @id secreview/javascript/escapes
 */

import javascript
import common

from Function f, string qual, string reason
where
  qual = containerQualName(f) and
  (
    not exists(qualName(f)) and reason = "anónima (se pasa como valor)"
    or
    exists(VarAccess va | va.getName() = functionName(f) and not va = any(InvokeExpr c).getCallee()) and
    reason = "usada como valor"
    or
    exists(MethodDefinition m, PropAccess pa |
      m.getBody() = f and
      pa.getPropertyName() = m.getName() and
      not pa = any(InvokeExpr c).getCallee()
    ) and
    reason = "método referenciado como valor"
    or
    exists(ExportNamedDeclaration e | e.getOperand() = f) and
    reason = "exportada (puede tener llamadores fuera del repo)"
  )
select f.getFile().getRelativePath(), qual, reason
