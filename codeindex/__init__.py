"""Índice de código consultable para el agente de seguridad (fase 2).

    from codeindex import open_index
    idx = open_index(Path("repo"), backend="auto")   # CodeQL, o tree-sitter si CodeQL no puede
    idx.find_symbol("run_query")
"""

from __future__ import annotations

from pathlib import Path

from codeindex.base import CodeIndex
from codeindex.codeql_backend import CodeQLBuildError, CodeQLIndex, CodeQLUnavailable
from codeindex.treesitter_backend import TreeSitterIndex

DEFAULT_CACHE = Path(__file__).resolve().parent.parent / ".cache" / "codeindex"

__all__ = ["CodeIndex", "CodeQLIndex", "TreeSitterIndex", "open_index", "DEFAULT_CACHE"]


def open_index(repo: Path, *, backend: str = "auto", cache_dir: Path | None = None,
               entrypoints_file: Path | None = None, **codeql_options) -> CodeIndex:
    """backend: 'codeql', 'treesitter' o 'auto' (CodeQL y, si no puede construir la base,
    tree-sitter; el motivo queda en `fallback_reason`)."""
    cache = cache_dir or DEFAULT_CACHE
    if backend == "treesitter":
        return TreeSitterIndex(repo, cache, entrypoints_file=entrypoints_file).build()
    if backend not in ("codeql", "auto"):
        raise ValueError(f"backend desconocido: {backend!r}")
    try:
        return CodeQLIndex(repo, cache, entrypoints_file=entrypoints_file, **codeql_options).build()
    except (CodeQLUnavailable, CodeQLBuildError) as exc:
        if backend == "codeql":
            raise
        idx = TreeSitterIndex(repo, cache, entrypoints_file=entrypoints_file).build()
        idx.fallback_reason = str(exc)  # type: ignore[attr-defined]
        return idx
