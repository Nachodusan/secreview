"""Interfaz común de los importadores de corpus.

Un importador produce PARES (vulnerable, parcheado) del mismo código. Así el corpus
queda 50/50 por construcción y cada falso positivo sobre un caso limpio se puede
atribuir al CWE de su par.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field

from runner.corpus import Case


@dataclass
class CasePair:
    vulnerable: Case
    patched: Case


@dataclass
class ImportReport:
    """Qué se importó y qué se descartó (y por qué). Nada se descarta en silencio."""

    imported_pairs: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    skipped_examples: dict[str, list[str]] = field(default_factory=dict)

    def skip(self, reason: str, example: str) -> None:
        self.skipped[reason] += 1
        examples = self.skipped_examples.setdefault(reason, [])
        if len(examples) < 5:
            examples.append(example)


class CorpusImporter(ABC):
    name: str

    @abstractmethod
    def iter_pairs(self, report: ImportReport) -> Iterator[CasePair]:
        """Genera pares vulnerable/parcheado; registra en `report` lo que descarte."""
