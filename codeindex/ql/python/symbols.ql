/**
 * @name secreview: símbolos
 * @description Definiciones de funciones, métodos, clases y variables de módulo.
 * @kind table
 * @id secreview/python/symbols
 */

import python
import common

string params(Function f) {
  result =
    concat(int i, string n | n = f.getArg(i).(Name).getId() | n, ", " order by i) +
      concat(string v | v = "*" + f.getVararg().(Name).getId() | ", " + v) +
      concat(string k | k = "**" + f.getKwarg().(Name).getId() | ", " + k)
}

from string file, int line, string kind, string name, string qualname, string signature
where
  exists(Function f |
    file = f.getLocation().getFile().getRelativePath() and
    line = f.getLocation().getStartLine() and
    (if f.isMethod() then kind = "method" else kind = "function") and
    name = f.getName() and
    qualname = f.getQualifiedName() and
    signature = "def " + f.getName() + "(" + params(f) + ")"
  )
  or
  exists(Class c |
    file = c.getLocation().getFile().getRelativePath() and
    line = c.getLocation().getStartLine() and
    kind = "class" and
    name = c.getName() and
    qualname = c.getQualifiedName() and
    signature = "class " + c.getName()
  )
  or
  exists(Name n, Module m |
    n.isDefinition() and
    n.getScope() = m and
    exists(AssignStmt a | a.getATarget() = n) and
    file = m.getFile().getRelativePath() and
    line = n.getLocation().getStartLine() and
    kind = "variable" and
    name = n.getId() and
    qualname = n.getId() and
    signature = n.getId() + " = ..."
  )
select file, line, kind, name, qualname, signature
