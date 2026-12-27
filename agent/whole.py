"""Modo repo completo: un diff sintético donde cada archivo cuenta como recién agregado.

El agente está construido alrededor de un diff: mira lo que cambió. Para revisar algo que
no tiene PR -una página ya publicada, un proyecto que nunca se revisó- se arma un diff
donde cada archivo aparece como nuevo y cada línea como agregada. El resto del pipeline no
cambia: los mismos disparadores, los mismos especialistas, la misma traza.

El costo hay que decirlo: sin diff no hay prioridad. En un PR el agente concentra el
presupuesto en lo que se tocó; acá tiene que mirar todo, así que conviene acotar con
--include y revisar `omitidos` en la traza para saber qué quedó afuera y por qué.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import Path

from codeindex.repo import SKIP_DIRS, list_files

# Extensiones que el modo repo-completo considera código. Es un superconjunto de lo que el
# índice sabe parsear: .php entra aunque no haya parser, porque los sumideros se detectan
# por patrón y el modelo lee la fuente igual (queda declarado como bloque sin estructura).
SCAN_EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".html", ".htm")

MAX_BYTES = 400_000
MAX_LINE = 2_000  # una línea más larga que esto es código minificado: ilegible para el modelo


@dataclass
class Omitted:
    path: str
    reason: str


def _all_files(repo: Path) -> list[str]:
    """Todo el árbol, incluso lo que .gitignore excluye. Hace falta más seguido de lo que
    parece: es habitual que el endpoint con la clave esté ignorado justamente por tener la
    clave, y es el archivo que más importa revisar."""
    out = []
    for path in repo.rglob("*"):
        rel = path.relative_to(repo)
        if path.is_file() and not any(part in SKIP_DIRS for part in rel.parts):
            out.append(rel.as_posix())
    return sorted(out)


def scan_files(repo: Path, *, exts: tuple[str, ...] = SCAN_EXTS, include: list[str] | None = None,
               max_bytes: int = MAX_BYTES, include_ignored: bool = False) -> tuple[list[str], list[Omitted]]:
    """Archivos a revisar y, por separado, los omitidos con el motivo. Nunca se recorta en
    silencio: la lista de omitidos va a la traza y al resumen."""
    keep: list[str] = []
    out: list[Omitted] = []
    for rel in (_all_files(repo) if include_ignored else list_files(repo)):
        if not rel.endswith(exts):
            continue
        if include and not any(fnmatch.fnmatch(rel, g) for g in include):
            out.append(Omitted(rel, f"no coincide con --include {include}"))
            continue
        path = repo / rel
        try:
            size = path.stat().st_size
        except OSError as exc:
            out.append(Omitted(rel, f"no se pudo leer: {exc}"))
            continue
        if size > max_bytes:
            out.append(Omitted(rel, f"pesa {size} bytes (límite {max_bytes})"))
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            out.append(Omitted(rel, f"no se pudo leer: {exc}"))
            continue
        lines = text.splitlines()
        if lines and max(len(ln) for ln in lines) > MAX_LINE:
            out.append(Omitted(rel, f"parece minificado (línea de {max(len(ln) for ln in lines)} caracteres)"))
            continue
        if not lines:
            out.append(Omitted(rel, "archivo vacío"))
            continue
        keep.append(rel)
    return keep, out


def synthetic_diff(repo: Path, files: list[str]) -> str:
    """Diff unificado válido donde cada archivo es nuevo (todas sus líneas, agregadas)."""
    parts: list[str] = []
    for rel in files:
        lines = (repo / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        parts.append(f"diff --git a/{rel} b/{rel}")
        parts.append("new file mode 100644")
        parts.append("--- /dev/null")
        parts.append(f"+++ b/{rel}")
        parts.append(f"@@ -0,0 +1,{len(lines)} @@")
        parts.extend("+" + ln for ln in lines)
    return "\n".join(parts) + ("\n" if parts else "")
