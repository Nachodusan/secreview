/** Utilidades compartidas por las queries del índice (JavaScript/TypeScript). */

import javascript

/** Nombre de una función: declarada, expresión con nombre, o asignada a una variable/propiedad. */
string functionName(Function f) {
  result = f.getName()
  or
  not exists(f.getName()) and
  exists(VariableDeclarator d | d.getInit() = f and result = d.getBindingPattern().(VarDecl).getName())
  or
  not exists(f.getName()) and
  exists(MethodDefinition m | m.getBody() = f and result = m.getName())
}

/** Nombre calificado: clases y funciones contenedoras con nombre, unidas por punto. */
string qualName(Function f) {
  exists(MethodDefinition m | m.getBody() = f |
    result = m.getDeclaringClass().getName() + "." + m.getName()
  )
  or
  not exists(MethodDefinition m | m.getBody() = f) and
  (
    exists(Function outer | outer = f.getEnclosingContainer() and exists(functionName(f)) |
      result = qualName(outer) + "." + functionName(f)
    )
    or
    not f.getEnclosingContainer() instanceof Function and result = functionName(f)
  )
}

string containerQualName(StmtContainer c) {
  result = qualName(c)
  or
  c instanceof TopLevel and result = "<module>"
  or
  c instanceof Function and
  not exists(qualName(c)) and
  result = "<anonymous@" + c.(Function).getLocation().getStartLine() + ">"
}

string calleeText(DataFlow::InvokeNode call) {
  result = call.getCalleeNode().asExpr().(PropAccess).getQualifiedName()
  or
  not exists(call.getCalleeNode().asExpr().(PropAccess).getQualifiedName()) and
  result = call.getCalleeName()
  or
  not exists(call.getCalleeName()) and
  not exists(call.getCalleeNode().asExpr().(PropAccess).getQualifiedName()) and
  result = "?"
}
