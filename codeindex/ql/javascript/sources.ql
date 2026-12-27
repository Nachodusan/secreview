/**
 * @name secreview: fuentes de CodeQL
 * @kind table
 * @id secreview/javascript/sources
 */

import javascript

from ThreatModelSource s, string file, int line
where
  file = s.getFile().getRelativePath() and
  line = s.getStartLine()
select file, line, s.getThreatModel(), s.getSourceType()
