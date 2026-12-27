/** Utilidades compartidas por las queries del índice (Python). */

import python

/** Nombre calificado de un scope: Clase.metodo, externa.interna, o <module>. */
string scopeQualName(Scope s) {
  result = s.(Function).getQualifiedName()
  or
  result = s.(Class).getQualifiedName()
  or
  s instanceof Module and result = "<module>"
}

/** Texto con puntos de una expresión de llamada: os.path.join, self.run, foo. */
string dottedName(Expr e) {
  result = e.(Name).getId()
  or
  result = dottedName(e.(Attribute).getObject()) + "." + e.(Attribute).getName()
  or
  not e instanceof Name and
  not e instanceof Attribute and
  result = "?" and
  exists(e)
}
