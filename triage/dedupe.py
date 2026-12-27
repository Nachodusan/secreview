"""Paso 1: deduplicación entre analizadores por (archivo, línea ±3, familia de CWE).

Usa el mismo mapeo de familias que el scoring de la fase 1 (scoring/cwe_families.yaml).
Al fusionar se conservan TODOS los findings de origen con su reasoning: el finding
fusionado toma la ubicación, CWE y severidad del origen de mayor confianza.
"""

from __future__ import annotations

from scoring.cwe import family_label, normalize_cwe, same_family
from triage.models import Origin

LINE_TOLERANCE = 3
_SEV_RANK = {"high": 3, "medium": 2, "low": 1}


def cluster(origins: list[Origin], tolerance: int = LINE_TOLERANCE) -> list[list[Origin]]:
    """Agrupa con union-find: dos findings van juntos si están en el mismo archivo, a
    ±tolerance líneas y con CWE de la misma familia (la relación se cierra transitivamente)."""
    parent = list(range(len(origins)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    norm = [normalize_cwe(o.cwe) for o in origins]
    order = sorted(range(len(origins)), key=lambda i: (origins[i].file, origins[i].line))
    for a_pos, a in enumerate(order):
        for b in order[a_pos + 1:]:
            oa, ob = origins[a], origins[b]
            if ob.file != oa.file or ob.line - oa.line > tolerance:
                break
            if norm[a] and norm[b] and same_family(norm[a], norm[b]):
                parent[find(b)] = find(a)
    groups: dict[int, list[Origin]] = {}
    for i in range(len(origins)):
        groups.setdefault(find(i), []).append(origins[i])
    return sorted(groups.values(), key=lambda g: (g[0].file, min(o.line for o in g)))


def representative(group: list[Origin]) -> Origin:
    return max(group, key=lambda o: (o.confidence, _SEV_RANK.get(o.severity, 0), -o.line))


def merged_fields(group: list[Origin]) -> dict:
    rep = representative(group)
    cwe = normalize_cwe(rep.cwe) or rep.cwe
    severity = max((o.severity for o in group), key=lambda s: _SEV_RANK.get(s, 0))
    return {"file": rep.file, "line": rep.line, "cwe": cwe, "family": family_label(normalize_cwe(cwe)),
            "severity": severity, "confidence": max(o.confidence for o in group)}
