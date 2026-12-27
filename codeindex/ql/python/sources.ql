/**
 * @name secreview: fuentes de CodeQL
 * @description Fuentes de datos no confiables según los modelos de frameworks de CodeQL (todas las threat models).
 * @kind table
 * @id secreview/python/sources
 */

import python
import semmle.python.Concepts

from ThreatModelSource s, string file, int line
where
  file = s.getLocation().getFile().getRelativePath() and
  line = s.getLocation().getStartLine()
select file, line, s.getThreatModel(), s.getSourceType()
