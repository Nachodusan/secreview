"""Normalización de identificadores CWE y mapeo de familias.

Lo usan el scoring de la fase 1 y la deduplicación de las fases 3 y 4, así que las
tres fases comparan CWE con exactamente la misma regla.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml

FAMILIES_FILE = Path(__file__).with_name("cwe_families.yaml")

_CWE_RE = re.compile(r"CWE[\s_:#-]*0*(\d{1,4})\b", re.IGNORECASE)
_BARE_RE = re.compile(r"^\s*0*(\d{1,4})\s*$")

# Nombres que los modelos chicos emiten a veces en lugar del número. El orden importa:
# los patrones más específicos van antes que los genéricos.
_NAME_ALIASES: list[tuple[re.Pattern[str], int]] = [
    (re.compile(p, re.IGNORECASE), n)
    for p, n in [
        (r"sql\s*injection|\bsqli\b", 89),
        (r"ldap\s*injection", 90),
        (r"xpath\s*injection", 643),
        (r"template\s*injection|\bssti\b", 1336),
        # Antes que command injection a propósito: un advisory o un modelo que diga
        # "Command Injection Through Argument Injection" describe la forma específica,
        # y CWE-88 comparte familia con 78, así que acertar el número fino no cuesta
        # coincidencias y sí gana precisión en los reportes.
        (r"argument\s*injection", 88),
        (r"(os\s*)?command\s*injection|shell\s*injection", 78),
        (r"code\s*injection", 94),
        (r"cross[\s-]*site\s*scripting|\bxss\b", 79),
        (r"response\s*splitting|crlf\s*injection", 113),
        (r"path\s*traversal|directory\s*traversal", 22),
        (r"format\s*string", 134),
        (r"integer\s*underflow", 191),
        (r"integer\s*overflow|arithmetic\s*overflow", 190),
        (r"use[\s-]*after[\s-]*free", 416),
        (r"double[\s-]*free", 415),
        (r"null\s*(pointer)?\s*dereference", 476),
        (r"stack[\s-]*based\s*buffer\s*overflow", 121),
        (r"heap[\s-]*based\s*buffer\s*overflow", 122),
        (r"buffer\s*(overflow|overrun)", 120),
        (r"out[\s-]*of[\s-]*bounds\s*write", 787),
        (r"out[\s-]*of[\s-]*bounds\s*read|buffer\s*over-?read", 125),
        (r"hard[\s-]*coded\s*(password|credential|secret|key)", 798),
        (r"insecure\s*deserializ|unsafe\s*deserializ|deserialization", 502),
        (r"open\s*redirect", 601),
        (r"\bssrf\b|server[\s-]*side\s*request\s*forgery", 918),
        (r"\bxxe\b|xml\s*external\s*entit", 611),
        (r"divi(de|sion)\s*by\s*zero", 369),
        (r"memory\s*leak", 401),
        (r"(weak|insecure|predictable)\s*(random|prng)", 338),
        (r"(broken|weak|risky)\s*(crypto|cipher|hash)", 327),
        (r"missing\s*authori[sz]ation", 862),
        (r"(incorrect|improper)\s*authori[sz]ation", 863),
        (r"missing\s*authentication", 306),
        (r"cleartext\s*(transmission|storage)", 319),
        (r"uninitiali[sz]ed", 457),
        (r"unsafe\s*reflection", 470),
    ]
]

ParseMethod = Literal["id", "bare_number", "alias", "unparsed"]


@dataclass(frozen=True)
class ParsedCwe:
    cwe: str | None  # forma canónica "CWE-<n>" o None si no se pudo interpretar
    method: ParseMethod
    raw: str


def parse_cwe(raw: object) -> ParsedCwe:
    """Interpreta lo que haya emitido el modelo ("CWE-078", "cwe 89", "89", "SQL Injection").

    Devuelve también el método usado, para que el reporte pueda mostrar cuántas veces
    hubo que adivinar el CWE a partir de un nombre.
    """
    text = "" if raw is None else str(raw)
    if isinstance(raw, int) and not isinstance(raw, bool):
        return ParsedCwe(f"CWE-{raw}", "bare_number", text)
    m = _CWE_RE.search(text)
    if m:
        return ParsedCwe(f"CWE-{int(m.group(1))}", "id", text)
    m = _BARE_RE.match(text)
    if m:
        return ParsedCwe(f"CWE-{int(m.group(1))}", "bare_number", text)
    for pattern, number in _NAME_ALIASES:
        if pattern.search(text):
            return ParsedCwe(f"CWE-{number}", "alias", text)
    return ParsedCwe(None, "unparsed", text)


def normalize_cwe(raw: object) -> str | None:
    return parse_cwe(raw).cwe


def cwe_number(cwe: str) -> int:
    m = _CWE_RE.search(cwe)
    if not m:
        raise ValueError(f"CWE inválido: {cwe!r}")
    return int(m.group(1))


@dataclass(frozen=True)
class FamilyTable:
    family_order: tuple[str, ...]
    members: dict[str, frozenset[int]]
    umbrellas: dict[int, frozenset[str]]

    def families_of(self, number: int) -> frozenset[str]:
        found = {name for name, nums in self.members.items() if number in nums}
        found |= self.umbrellas.get(number, frozenset())
        return frozenset(found)

    def primary_family(self, number: int) -> str:
        for name in self.family_order:
            if number in self.members[name]:
                return name
        if number in self.umbrellas:
            return f"CWE-{number} (paraguas)"
        return f"CWE-{number}"


@lru_cache(maxsize=4)
def load_family_table(path: Path = FAMILIES_FILE) -> FamilyTable:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    families = {str(k): frozenset(int(x) for x in v) for k, v in (data.get("families") or {}).items()}
    umbrellas_raw = data.get("umbrellas") or {}
    umbrellas: dict[int, frozenset[str]] = {}
    for number, fams in umbrellas_raw.items():
        unknown = [f for f in fams if f not in families]
        if unknown:
            raise ValueError(f"cwe_families.yaml: el paraguas {number} referencia familias inexistentes: {unknown}")
        umbrellas[int(number)] = frozenset(fams)
    return FamilyTable(tuple(families), families, umbrellas)


def families_of(cwe: str) -> frozenset[str]:
    """Familias de un CWE; un CWE sin familia forma una familia de un solo miembro."""
    number = cwe_number(cwe)
    fams = load_family_table().families_of(number)
    return fams if fams else frozenset({f"CWE-{number}"})


def same_family(a: str | None, b: str | None) -> bool:
    """True si ambos CWE son iguales o comparten familia. None nunca coincide."""
    if a is None or b is None:
        return False
    na, nb = cwe_number(a), cwe_number(b)
    if na == nb:
        return True
    table = load_family_table()
    return bool(table.families_of(na) & table.families_of(nb))


def family_label(cwe: str | None) -> str:
    """Familia principal, para agrupar filas en los reportes."""
    if cwe is None:
        return "sin_cwe"
    return load_family_table().primary_family(cwe_number(cwe))
