"""Identidad de un repo para el caché: (ruta, commit) o hash de contenido."""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path

LANG_BY_EXT = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    # HTML se analiza por su JavaScript embebido (ver ts_extract.html_scripts).
    ".html": "html", ".htm": "html",
}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".mypy_cache",
             ".pytest_cache", "site-packages", ".cache"}


def _git(repo: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def list_files(repo: Path) -> list[str]:
    """Archivos del repo (rutas relativas POSIX). Usa git si puede, para respetar .gitignore."""
    listed = _git(repo, "ls-files", "--cached", "--others", "--exclude-standard")
    if listed is not None and (repo / ".git").exists():
        files = [f for f in listed.splitlines() if f and (repo / f).is_file()]
    else:
        files = []
        for p in repo.rglob("*"):
            if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(repo).parts):
                files.append(p.relative_to(repo).as_posix())
    return sorted(files)


@dataclass(frozen=True)
class RepoFingerprint:
    root: str
    commit: str | None
    dirty: bool
    content_hash: str

    @property
    def key(self) -> str:
        """Clave de caché: el commit si el árbol está limpio; si no, el hash de contenido."""
        if self.commit and not self.dirty:
            return f"git-{self.commit[:16]}"
        return f"tree-{self.content_hash[:16]}"


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fingerprint(repo: Path, files: list[str] | None = None) -> RepoFingerprint:
    repo = repo.resolve()
    files = files if files is not None else list_files(repo)
    h = hashlib.sha256()
    for f in files:
        if Path(f).suffix in LANG_BY_EXT:
            h.update(f.encode() + b"\x00" + file_hash(repo / f).encode())
    commit = _git(repo, "rev-parse", "HEAD") if (repo / ".git").exists() else None
    dirty = bool(_git(repo, "status", "--porcelain")) if commit else True
    return RepoFingerprint(str(repo), commit, dirty, h.hexdigest())


def repo_cache_dir(base: Path, repo: Path) -> Path:
    digest = hashlib.sha256(str(repo.resolve()).encode()).hexdigest()[:12]
    return base / f"{repo.resolve().name}-{digest}"
