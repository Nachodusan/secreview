/**
 * @name secreview: funciones con posibles llamadores indirectos
 * @description Funciones decoradas o referenciadas como valor (callbacks, registro en frameworks):
 *              el call graph no ve a quien las invoca, así que "sin llamadores" no es concluyente.
 * @kind table
 * @id secreview/python/escapes
 */

import python

from Function f, string reason
where
  exists(f.getADecorator()) and reason = "decorada"
  or
  exists(Name n |
    n.getId() = f.getName() and
    n.getCtx() instanceof Load and
    not exists(Call c | c.getFunc() = n)
  ) and
  reason = "usada como valor"
  or
  f.isMethod() and
  exists(Attribute a |
    a.getName() = f.getName() and
    a.getCtx() instanceof Load and
    not exists(Call c | c.getFunc() = a)
  ) and
  reason = "método referenciado como valor"
select f.getLocation().getFile().getRelativePath(), f.getQualifiedName(), reason
