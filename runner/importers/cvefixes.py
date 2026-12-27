"""Importador de CVEfixes: interfaz definida, implementación pendiente.

CVEfixes (Bhandari et al., 2021) es una base SQLite armada a partir de commits que
arreglan CVE reales. Para este harness interesa porque da pares vulnerable/parcheado
de código real, no sintético como Juliet.

Plan de implementación (tablas del esquema público de CVEfixes):
  - `fixes` (cve_id, hash, repo_url) une cada CVE con su commit de fix.
  - `cwe_classification` (cve_id, cwe_id) da la etiqueta. Descartar 'NVD-CWE-Other' y
    'NVD-CWE-noinfo': no sirven como ground truth.
  - `method_change` (file_change_id, name, code, before_change, start_line, ...) tiene
    el método antes y después del fix. Un par = el método con before_change='True'
    (vulnerable) y el mismo método con before_change='False' (parcheado).
  - `file_change` (file_change_id, hash, filename, programming_language, diff, ...)
    da el lenguaje y el diff. La línea de la falla se aproxima con las líneas
    borradas por el diff dentro del método vulnerable (tolerancia ±3). Si el fix
    toca más de N líneas, marcar el caso como de localización poco confiable en
    `meta.origen` en vez de adivinar.

Cuidados:
  - Deduplicar métodos idénticos entre commits (CVEfixes tiene muchos).
  - Los commits de fix a veces mezclan refactors: filtrar pares cuyo diff no toque
    ninguna línea con relación plausible al CWE, o dejarlos aparte como subconjunto
    "ruidoso", reportado por separado.
  - No descargar nada en runtime: el importador lee un archivo .db local.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from runner.importers.base import CasePair, CorpusImporter, ImportReport


class CVEfixesImporter(CorpusImporter):
    name = "cvefixes"

    def __init__(self, db_path: Path, *, languages: list[str] | None = None, cwes: list[str] | None = None,
                 per_cwe: int | None = None, seed: int = 0) -> None:
        self.db_path = db_path
        self.languages = languages
        self.cwes = cwes
        self.per_cwe = per_cwe
        self.seed = seed

    def iter_pairs(self, report: ImportReport) -> Iterator[CasePair]:
        raise NotImplementedError(
            "El importador de CVEfixes todavía no está implementado. "
            "La interfaz y el plan están documentados en runner/importers/cvefixes.py."
        )
