"""Supresión: con `.secreview-ignore` (paso 4) o con un comentario en el código (paso 8).

Cada finding tiene un hash SEMÁNTICO que no depende del número de línea (que se mueve
con cada commit): sha256(archivo | familia de CWE | función contenedora | código de la
línea normalizado). Si alguien edita la línea marcada, el hash cambia y el finding vuelve
a aparecer: el código cambió, hay que mirarlo de nuevo.

Formato del archivo, una entrada por línea:
    <hash>  <motivo libre>
Las líneas que empiezan con # son comentarios.

**La marca en el código y el hash.** `# secreview: ignore CWE-22 — motivo` va en la línea
marcada o en la inmediatamente anterior. Como el hash incluye el texto de la línea, pegarle la
marca le cambiaba el id —5 de 5 en el PR de ejemplo, medido antes de implementar
(`results/mcp/criterio_silenciar.md`)— y eso además invalidaba cualquier entrada que ese
hallazgo ya tuviera en `.secreview-ignore`: las dos formas de silenciar se peleaban. Por eso
`semantic_hash` saca la marca antes de hashear, y **sólo la marca**: si sacara todos los
comentarios cambiaría el hash de cualquier línea que ya tenga uno común, invalidando las
entradas que ya existen.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from codeindex.repo import LANG_BY_EXT
from codeindex.ts_extract import extract

IGNORE_FILE = ".secreview-ignore"
_HASH_RE = re.compile(r"^([0-9a-f]{16})\b\s*(.*)$")

# La marca en el código. Sin sintaxis por lenguaje a propósito: se busca la cadena, sea el
# comentario con #, //, -- o <!-- -->. Escribir un parser de comentarios por lenguaje para
# encontrar algo tan distintivo es complejidad sin beneficio.
#   secreview: ignore                     silencia todo lo de esa línea
#   secreview: ignore CWE-22 — motivo     silencia sólo esa familia
# El separador del motivo puede ser —, --, : o nada.
MARCA_RE = re.compile(
    r"secreview\s*:\s*ignore\b[ \t]*(?P<cwe>(?:CWE-\d+[ \t]*,?[ \t]*)*)"
    r"(?:[-—–:]+[ \t]*)?(?P<motivo>.*)$",
    re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)
SIN_MOTIVO = "sin motivo"


class FunctionLocator:
    """Función contenedora de una línea, con tree-sitter (un parseo por archivo)."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self._facts: dict[str, object] = {}

    def scope_at(self, rel: str, line: int):
        """Scope más interno (TScope) que contiene la línea, o None."""
        lang = LANG_BY_EXT.get(Path(rel).suffix)
        path = self.repo / rel
        if lang is None or not path.is_file():
            return None
        if rel not in self._facts:
            data = path.read_bytes()
            self._facts[rel] = extract(rel, lang, data, hashlib.sha256(data).hexdigest())
        best = None
        for s in self._facts[rel].scopes:  # type: ignore[attr-defined]
            if s.start <= line <= s.end and (best is None or s.end - s.start < best.end - best.start):
                best = s
        return best

    def function_at(self, rel: str, line: int) -> str:
        scope = self.scope_at(rel, line)
        return scope.qualname if scope else "<module>"


def line_text(repo: Path, rel: str, line: int) -> str:
    try:
        lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return lines[line - 1] if 1 <= line <= len(lines) else ""


def sin_marca(code_line: str) -> str:
    """La línea sin la marca de secreview, para que ponerla no cambie el id.

    Se corta desde donde empieza la marca, y después se limpia lo que quedó del comentario que
    la contenía (`#`, `//`, `--`, `<!--`, `/*`). Así `f(x)  # secreview: ignore — motivo` hashea
    igual que `f(x)`, y una línea que ya tenía otro comentario conserva su hash de siempre.
    """
    m = MARCA_RE.search(code_line)
    if m is None:
        return code_line
    cabeza = code_line[: m.start()]
    return re.sub(r"(?:#+|//+|--+|<!--|/\*+|\{#)[ \t]*$", "", cabeza.rstrip()).rstrip()


def semantic_hash(file: str, family: str, function: str, code_line: str) -> str:
    normalized = re.sub(r"\s+", " ", sin_marca(code_line).strip())
    return hashlib.sha256(f"{file}|{family}|{function}|{normalized}".encode()).hexdigest()[:16]


def load_ignore(repo: Path, path: Path | None = None) -> dict[str, str]:
    p = path or repo / IGNORE_FILE
    if not p.exists():
        return {}
    out: dict[str, str] = {}
    for raw in p.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _HASH_RE.match(s)
        if m:
            out[m.group(1)] = m.group(2).lstrip("# ").strip() or "sin motivo"
    return out


def add_ignore(repo: Path, finding_id: str, reason: str, where: str = "", path: Path | None = None) -> Path:
    if not re.fullmatch(r"[0-9a-f]{16}", finding_id):
        raise ValueError(f"hash inválido {finding_id!r}: son 16 caracteres hexadecimales")
    p = path or repo / IGNORE_FILE
    header = "" if p.exists() else ("# .secreview-ignore: falsos positivos marcados a mano.\n"
                                     "# <hash semántico>  <motivo>   (el hash no depende del número de línea)\n")
    note = f"{reason.strip()} [{where}, {date.today().isoformat()}]" if where else f"{reason.strip()} [{date.today().isoformat()}]"
    with p.open("a", encoding="utf-8") as fh:
        fh.write(header + f"{finding_id}  {note}\n")
    return p


@dataclass(frozen=True)
class Marca:
    """Una marca de secreview encontrada en el código."""

    cwes: tuple[str, ...]      # vacío = silencia todo lo de esa línea
    motivo: str                # "" = sin motivo, y entonces no silencia nada
    linea: int                 # dónde estaba la marca
    propia: bool               # True si estaba en la línea marcada, False si en la anterior

    @property
    def donde(self) -> str:
        return "en la línea" if self.propia else f"en la línea {self.linea}, arriba"


def leer_marca(repo: Path, rel: str, line: int) -> Marca | None:
    """La marca que cubre esta línea: en la línea misma, o en la inmediatamente anterior."""
    for n, propia in ((line, True), (line - 1, False)):
        if n < 1:
            continue
        texto = line_text(repo, rel, n)
        m = MARCA_RE.search(texto)
        if m is None:
            continue
        # Una marca al final de una línea CON código es de esa línea, no de la siguiente: si no,
        # `f(a)  # secreview: ignore` silenciaría también el hallazgo de la línea de abajo. Para
        # valer hacia abajo, la línea tiene que ser sólo el comentario.
        if not propia and sin_marca(texto).strip():
            continue
        cwes = tuple(c.upper() for c in _CWE_RE.findall(m.group("cwe") or ""))
        return Marca(cwes=cwes, motivo=(m.group("motivo") or "").strip(" .;:-—–"),
                     linea=n, propia=propia)
    return None


def marca_para(repo: Path, rel: str, line: int, cwe: str) -> tuple[bool, str]:
    """¿Silencia la marca a este hallazgo? `(silencia, motivo)`.

    Sin marca devuelve `(False, "")`. Con marca que no silencia devuelve `(False, <por qué no>)`:
    el llamador lo pone en una nota, porque una marca que el usuario escribió y no hizo nada es
    justo lo que no puede pasar en silencio.
    """
    from scoring.cwe import same_family

    marca = leer_marca(repo, rel, line)
    if marca is None:
        return False, ""
    if not marca.motivo:
        return False, (f"hay una marca `secreview: ignore` {marca.donde} sin motivo escrito, así "
                       "que no silencia nada: agregale el motivo después de la marca")
    if marca.cwes and not any(same_family(c, cwe) for c in marca.cwes):
        return False, (f"hay una marca `secreview: ignore` {marca.donde} para "
                       f"{', '.join(marca.cwes)}, y este hallazgo es {cwe}: no lo silencia")
    alcance = (f"para {', '.join(marca.cwes)}" if marca.cwes else
               "sin CWE, así que silencia cualquier hallazgo de esa línea, incluido uno distinto "
               "que aparezca más adelante")
    return True, f"silenciado por una marca en el código {marca.donde} ({alcance}): {marca.motivo}"
