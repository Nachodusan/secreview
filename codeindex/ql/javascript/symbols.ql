/**
 * @name secreview: símbolos
 * @kind table
 * @id secreview/javascript/symbols
 */

import javascript
import common

string params(Function f) {
  result = concat(int i, Parameter p | p = f.getParameter(i) | p.getName(), ", " order by i)
}

from string file, int line, string kind, string name, string qualname, string signature
where
  exists(Function f |
    file = f.getFile().getRelativePath() and
    line = f.getLocation().getStartLine() and
    name = functionName(f) and
    qualname = qualName(f) and
    (if exists(MethodDefinition m | m.getBody() = f) then kind = "method" else kind = "function") and
    signature = "function " + name + "(" + params(f) + ")"
  )
  or
  exists(ClassDefinition c |
    file = c.getFile().getRelativePath() and
    line = c.getLocation().getStartLine() and
    kind = "class" and
    name = c.getName() and
    qualname = c.getName() and
    signature = "class " + c.getName()
  )
select file, line, kind, name, qualname, signature
